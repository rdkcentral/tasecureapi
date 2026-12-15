/*
 * Copyright 2026 Comcast Cable Communications Management, LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @section Description
 * @file main.c
 *
 * TA server process. It hosts the TA (taimpl) and serves the requests that the proxy TA client
 * (clientimpl/src/porting/ta_client_proxy.c) sends over a socket. It lets a client library of one bitness use a TA of
 * another bitness. The proxy TA client starts this program with the file descriptor of the socket as the only
 * argument. The program exits when the socket is closed.
 */

#include "log.h"
#include "ta.h"
#include "ta_proxy_protocol.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void free_params(ta_param params[NUM_TA_PARAMS]) {
    for (size_t i = 0; i < NUM_TA_PARAMS; i++) {
        free(params[i].mem_ref);
        params[i].mem_ref = NULL;
    }
}

static bool send_response(
        int fd,
        sa_status status,
        const uint32_t param_types[NUM_TA_PARAMS],
        const ta_param params[NUM_TA_PARAMS]) {

    ta_proxy_response_header response;
    memset(&response, 0, sizeof(response));
    response.magic = TA_PROXY_MAGIC;
    response.status = (int32_t) status;
    for (size_t i = 0; i < NUM_TA_PARAMS; i++) {
        if (ta_proxy_param_is_output(param_types[i]))
            response.param_sizes[i] = params[i].mem_ref_size;
    }

    if (!ta_proxy_write_all(fd, &response, sizeof(response)))
        return false;

    for (size_t i = 0; i < NUM_TA_PARAMS; i++) {
        if (ta_proxy_param_is_output(param_types[i]) && response.param_sizes[i] > 0 &&
                !ta_proxy_write_all(fd, params[i].mem_ref, (size_t) response.param_sizes[i]))
            return false;
    }

    return true;
}

// Returns false if the communication with the client failed. The server cannot continue in that case.
static bool handle_invoke(
        int fd,
        void* session,
        const ta_proxy_request_header* request) {

    uint32_t param_types[NUM_TA_PARAMS];
    uint64_t capacities[NUM_TA_PARAMS];
    ta_param params[NUM_TA_PARAMS];
    memset(params, 0, sizeof(params));
    bool result = false;

    do {
        bool valid = true;
        for (size_t i = 0; i < NUM_TA_PARAMS; i++) {
            param_types[i] = request->param_types[i];
            capacities[i] = request->param_sizes[i];
            bool is_null = param_types[i] == TEEC_NONE || (request->null_mask & ((uint32_t) 1 << i)) != 0;
            if (!ta_proxy_param_is_supported(param_types[i]) || capacities[i] > TA_PROXY_MAX_PARAM_SIZE ||
                    (is_null && capacities[i] != 0)) {
                valid = false;
                break;
            }

            if (is_null)
                continue;

            // Allocate at least one byte so that an empty parameter is not NULL.
            params[i].mem_ref = calloc(1, capacities[i] > 0 ? (size_t) capacities[i] : 1);
            if (params[i].mem_ref == NULL) {
                ERROR("calloc failed");
                valid = false;
                break;
            }

            params[i].mem_ref_size = capacities[i];
        }

        if (!valid) {
            ERROR("Invalid invoke request");
            break;
        }

        bool read_ok = true;
        for (size_t i = 0; i < NUM_TA_PARAMS; i++) {
            if (ta_proxy_param_is_input(param_types[i]) && capacities[i] > 0 &&
                    !ta_proxy_read_all(fd, params[i].mem_ref, (size_t) capacities[i])) {
                read_ok = false;
                break;
            }
        }

        if (!read_ok) {
            ERROR("Could not read the parameters");
            break;
        }

        sa_status status = SA_STATUS_INVALID_PARAMETER;
        if (session != NULL)
            status = ta_invoke_command_handler(session, (SA_COMMAND_ID) request->command_id, param_types, params);
        else
            ERROR("Invoke command without an open session");

        // The TA must not return more data than the buffer can hold.
        for (size_t i = 0; i < NUM_TA_PARAMS; i++) {
            if (params[i].mem_ref_size > capacities[i]) {
                ERROR("The TA set an invalid size for param %zu", i);
                params[i].mem_ref_size = capacities[i];
            }
        }

        result = send_response(fd, status, param_types, params);
    } while (false);

    free_params(params);
    return result;
}

int main(int argc, char* argv[]) {
    if (argc != 2) {
        ERROR("Usage: %s <socket fd>", argv[0]);
        return EXIT_FAILURE;
    }

    char* end = NULL;
    long fd_value = strtol(argv[1], &end, 10);
    if (end == argv[1] || *end != '\0' || fd_value < 0 || fd_value > INT32_MAX) {
        ERROR("Invalid socket fd %s", argv[1]);
        return EXIT_FAILURE;
    }

    int fd = (int) fd_value;
    void* session = NULL;
    int exit_code = EXIT_SUCCESS;

    ta_proxy_request_header request;
    while (ta_proxy_read_all(fd, &request, sizeof(request))) {
        if (request.magic != TA_PROXY_MAGIC) {
            ERROR("Invalid request magic");
            exit_code = EXIT_FAILURE;
            break;
        }

        if (request.opcode == TA_PROXY_OPEN_SESSION) {
            sa_status status = SA_STATUS_INVALID_PARAMETER;
            if (session == NULL) {
                status = ta_open_session_handler(&session);
                if (status != SA_STATUS_OK)
                    session = NULL;
            }

            ta_param params[NUM_TA_PARAMS];
            uint32_t param_types[NUM_TA_PARAMS] = {TEEC_NONE, TEEC_NONE, TEEC_NONE, TEEC_NONE};
            memset(params, 0, sizeof(params));
            if (!send_response(fd, status, param_types, params))
                break;
        } else if (request.opcode == TA_PROXY_CLOSE_SESSION) {
            if (session != NULL) {
                ta_close_session_handler(session);
                session = NULL;
            }

            ta_param params[NUM_TA_PARAMS];
            uint32_t param_types[NUM_TA_PARAMS] = {TEEC_NONE, TEEC_NONE, TEEC_NONE, TEEC_NONE};
            memset(params, 0, sizeof(params));
            if (!send_response(fd, SA_STATUS_OK, param_types, params))
                break;
        } else if (request.opcode == TA_PROXY_INVOKE_COMMAND) {
            if (!handle_invoke(fd, session, &request)) {
                exit_code = EXIT_FAILURE;
                break;
            }
        } else {
            ERROR("Invalid opcode %u", request.opcode);
            exit_code = EXIT_FAILURE;
            break;
        }
    }

    // The client closed the socket or the communication failed. Release the TA session if it is still open.
    if (session != NULL)
        ta_close_session_handler(session);

    close(fd);
    return exit_code;
}
