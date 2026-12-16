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
 * @file ta_client_proxy.c
 * This file implements the TA client interfaces by forwarding every call to a TA server process (ta_server) over a
 * Unix socket. The TA server can have a different bitness than the client library, for example a 32-bit client with a
 * 64-bit TA. It is used instead of ta_client.c when the TA_PROXY CMake option is on. The TA server process is started
 * on the first open session and is stopped when the session is closed.
 */

#include "log.h"
#include "ta_client.h" // NOLINT
#include "ta_proxy_protocol.h"
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef TA_SERVER_DEFAULT_PATH
#define TA_SERVER_DEFAULT_PATH "ta_server"
#endif

typedef struct {
    int fd;
    pid_t pid;
    pthread_mutex_t mutex;
} proxy_session;

static bool spawn_server(proxy_session* session) {
    const char* path = getenv(TA_PROXY_SERVER_ENV);
    if (path == NULL || path[0] == '\0')
        path = TA_SERVER_DEFAULT_PATH;

    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) != 0) {
        ERROR("socketpair failed");
        return false;
    }

    // Prepare everything the child needs before fork because only async-signal-safe functions can run after it.
    char fd_arg[16];
    snprintf(fd_arg, sizeof(fd_arg), "%d", fds[1]);
    char* argv[] = {(char*) path, fd_arg, NULL};

    pid_t pid = fork();
    if (pid < 0) {
        ERROR("fork failed");
        close(fds[0]);
        close(fds[1]);
        return false;
    }

    if (pid == 0) {
        // Only the TA end of the socket must survive exec.
        int flags = fcntl(fds[1], F_GETFD);
        if (flags < 0 || fcntl(fds[1], F_SETFD, flags & ~FD_CLOEXEC) < 0)
            _exit(126);

        execv(path, argv);
        _exit(127);
    }

    close(fds[1]);
    session->fd = fds[0];
    session->pid = pid;
    return true;
}

static void stop_server(proxy_session* session) {
    if (session->fd >= 0) {
        close(session->fd);
        session->fd = -1;
    }

    // The TA server exits when it sees the socket closed.
    if (session->pid > 0) {
        int wait_status;
        while (waitpid(session->pid, &wait_status, 0) < 0 && errno == EINTR)
            ;

        session->pid = -1;
    }
}

static sa_status send_simple_request(
        proxy_session* session,
        ta_proxy_opcode opcode) {

    ta_proxy_request_header request;
    memset(&request, 0, sizeof(request));
    request.magic = TA_PROXY_MAGIC;
    request.opcode = opcode;
    if (!ta_proxy_write_all(session->fd, &request, sizeof(request))) {
        ERROR("Could not send request %d to the TA server", opcode);
        return SA_STATUS_INTERNAL_ERROR;
    }

    ta_proxy_response_header response;
    if (!ta_proxy_read_all(session->fd, &response, sizeof(response)) || response.magic != TA_PROXY_MAGIC) {
        ERROR("Could not read the response to request %d from the TA server", opcode);
        return SA_STATUS_INTERNAL_ERROR;
    }

    return (sa_status) response.status;
}

sa_status ta_open_session(void** session_context) {
    if (session_context == NULL) {
        ERROR("NULL session_context");
        return SA_STATUS_NULL_PARAMETER;
    }

    proxy_session* session = calloc(1, sizeof(proxy_session));
    if (session == NULL) {
        ERROR("calloc failed");
        return SA_STATUS_INTERNAL_ERROR;
    }

    session->fd = -1;
    session->pid = -1;
    if (pthread_mutex_init(&session->mutex, NULL) != 0) {
        ERROR("pthread_mutex_init failed");
        free(session);
        return SA_STATUS_INTERNAL_ERROR;
    }

    sa_status status = SA_STATUS_INTERNAL_ERROR;
    if (spawn_server(session))
        status = send_simple_request(session, TA_PROXY_OPEN_SESSION);

    if (status != SA_STATUS_OK) {
        stop_server(session);
        pthread_mutex_destroy(&session->mutex);
        free(session);
        return status;
    }

    *session_context = session;
    return SA_STATUS_OK;
}

void ta_close_session(void* session_context) {
    proxy_session* session = (proxy_session*) session_context;
    if (session == NULL)
        return;

    pthread_mutex_lock(&session->mutex);
    if (session->fd >= 0)
        send_simple_request(session, TA_PROXY_CLOSE_SESSION);

    stop_server(session);
    pthread_mutex_unlock(&session->mutex);
    pthread_mutex_destroy(&session->mutex);
    free(session);
}

// Sends the request and reads the response. The caller must hold the session mutex. Returns false if the
// communication with the TA server failed. Otherwise status is the status the TA returned.
static bool transact(
        proxy_session* session,
        const ta_proxy_request_header* request,
        const uint32_t param_types[NUM_TA_PARAMS],
        ta_param params[NUM_TA_PARAMS],
        sa_status* status) {

    if (!ta_proxy_write_all(session->fd, request, sizeof(*request))) {
        ERROR("Could not send the request header to the TA server");
        return false;
    }

    for (size_t i = 0; i < NUM_TA_PARAMS; i++) {
        if (ta_proxy_param_is_input(param_types[i]) && request->param_sizes[i] > 0 &&
                !ta_proxy_write_all(session->fd, params[i].mem_ref, (size_t) request->param_sizes[i])) {
            ERROR("Could not send the data of param %zu to the TA server", i);
            return false;
        }
    }

    ta_proxy_response_header response;
    if (!ta_proxy_read_all(session->fd, &response, sizeof(response)) || response.magic != TA_PROXY_MAGIC) {
        ERROR("Could not read the response header from the TA server");
        return false;
    }

    for (size_t i = 0; i < NUM_TA_PARAMS; i++) {
        if (!ta_proxy_param_is_output(param_types[i]))
            continue;

        // The TA can return less data than the capacity of the buffer but never more.
        uint64_t size = response.param_sizes[i];
        if (size > request->param_sizes[i] || (params[i].mem_ref == NULL && size != 0)) {
            ERROR("The TA server returned an invalid size for param %zu", i);
            return false;
        }

        if (size > 0 && !ta_proxy_read_all(session->fd, params[i].mem_ref, (size_t) size)) {
            ERROR("Could not read the data of param %zu from the TA server", i);
            return false;
        }

        params[i].mem_ref_size = size;
    }

    *status = (sa_status) response.status;
    return true;
}

sa_status ta_invoke_command(
        void* session_context,
        SA_COMMAND_ID command_id,
        const uint32_t param_types[NUM_TA_PARAMS],
        ta_param params[NUM_TA_PARAMS]) {

    proxy_session* session = (proxy_session*) session_context;
    if (session == NULL || param_types == NULL || params == NULL) {
        ERROR("NULL parameter");
        return SA_STATUS_NULL_PARAMETER;
    }

    ta_proxy_request_header request;
    memset(&request, 0, sizeof(request));
    request.magic = TA_PROXY_MAGIC;
    request.opcode = TA_PROXY_INVOKE_COMMAND;
    request.command_id = (uint32_t) command_id;
    for (size_t i = 0; i < NUM_TA_PARAMS; i++) {
        if (!ta_proxy_param_is_supported(param_types[i])) {
            ERROR("param_types[%zu] is not supported", i);
            return SA_STATUS_INVALID_PARAMETER;
        }

        request.param_types[i] = param_types[i];
        if (param_types[i] == TEEC_NONE)
            continue;

        if (params[i].mem_ref == NULL) {
            request.null_mask |= (uint32_t) 1 << i;
            if (params[i].mem_ref_size != 0) {
                ERROR("params[%zu].mem_ref_size was set to the wrong value", i);
                return SA_STATUS_INVALID_PARAMETER;
            }
        }

        if (params[i].mem_ref_size > TA_PROXY_MAX_PARAM_SIZE) {
            ERROR("params[%zu].mem_ref_size is too large", i);
            return SA_STATUS_INVALID_PARAMETER;
        }

        request.param_sizes[i] = params[i].mem_ref_size;
    }

    if (pthread_mutex_lock(&session->mutex) != 0) {
        ERROR("pthread_mutex_lock failed");
        return SA_STATUS_INTERNAL_ERROR;
    }

    sa_status status = SA_STATUS_INTERNAL_ERROR;
    if (session->fd >= 0) {
        if (!transact(session, &request, param_types, params, &status)) {
            // The stream could be out of sync, so the session cannot be used any more.
            status = SA_STATUS_INTERNAL_ERROR;
            stop_server(session);
        }
    } else {
        ERROR("The TA server is not running");
    }

    pthread_mutex_unlock(&session->mutex);
    return status;
}

void* ta_alloc_shared_memory(size_t size) {
    return malloc(size);
}

void ta_free_shared_memory(void* buffer) {
    if (buffer != NULL)
        free(buffer);
}
