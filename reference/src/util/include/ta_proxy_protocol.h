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
 * @file ta_proxy_protocol.h
 *
 * This file defines the wire protocol between the proxy TA client (ta_client_proxy.c) and the TA server process
 * (ta_server). It lets a client library built for one bitness (for example 32-bit) use a TA built for another
 * bitness (for example 64-bit). All fields have a fixed width and the structures are packed, so the layout is the same
 * for 32-bit and 64-bit builds. Pointers are never sent. The payload of each memory reference is sent as bytes.
 *
 * Request:  ta_proxy_request_header, then the payload of each memory reference parameter, in parameter order.
 * Response: ta_proxy_response_header, then the payload of each OUT and INOUT parameter, in parameter order.
 */

#ifndef TA_PROXY_PROTOCOL_H
#define TA_PROXY_PROTOCOL_H

#include "sa_ta_types.h"
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TA_PROXY_NUM_PARAMS 4
#define TA_PROXY_MAGIC 0x54415850U // "TAXP"
#define TA_PROXY_MAX_PARAM_SIZE ((uint64_t) 512 * 1024 * 1024)

// Name of the environment variable that overrides the path of the TA server executable.
#define TA_PROXY_SERVER_ENV "SA_TA_SERVER"

typedef enum {
    TA_PROXY_OPEN_SESSION = 1,
    TA_PROXY_CLOSE_SESSION = 2,
    TA_PROXY_INVOKE_COMMAND = 3
} ta_proxy_opcode;

#pragma pack(push, 1)

typedef struct {
    uint32_t magic;
    uint32_t opcode;
    uint32_t command_id;
    uint32_t null_mask; // Bit i is set if params[i].mem_ref was NULL.
    uint32_t param_types[TA_PROXY_NUM_PARAMS];
    uint64_t param_sizes[TA_PROXY_NUM_PARAMS];
} ta_proxy_request_header;

typedef struct {
    uint32_t magic;
    int32_t status;
    uint64_t param_sizes[TA_PROXY_NUM_PARAMS]; // The mem_ref_size values after the TA ran.
} ta_proxy_response_header;

#pragma pack(pop)

/**
 * Checks if the data of a parameter is sent from the client to the TA. The data of an OUT parameter is sent too. When
 * the TA runs in the client process, it writes into the buffer of the client and the bytes that it does not write keep
 * their value. The TA server must give the TA a buffer with the same content to get the same result.
 */
static inline bool ta_proxy_param_is_input(uint32_t param_type) {
    return param_type == TEEC_MEMREF_TEMP_INPUT || param_type == TEEC_MEMREF_TEMP_INOUT ||
           param_type == TEEC_MEMREF_TEMP_OUTPUT || param_type == TEEC_MEMREF_PARTIAL_INPUT ||
           param_type == TEEC_MEMREF_PARTIAL_INOUT || param_type == TEEC_MEMREF_PARTIAL_OUTPUT ||
           param_type == TEEC_MEMREF_WHOLE;
}

/**
 * Checks if the data of a parameter is sent from the TA back to the client.
 */
static inline bool ta_proxy_param_is_output(uint32_t param_type) {
    return param_type == TEEC_MEMREF_TEMP_OUTPUT || param_type == TEEC_MEMREF_TEMP_INOUT ||
           param_type == TEEC_MEMREF_PARTIAL_OUTPUT || param_type == TEEC_MEMREF_PARTIAL_INOUT ||
           param_type == TEEC_MEMREF_WHOLE;
}

/**
 * Checks if a parameter type is a memory reference type that the proxy supports.
 */
static inline bool ta_proxy_param_is_supported(uint32_t param_type) {
    return param_type == TEEC_NONE || ta_proxy_param_is_input(param_type) || ta_proxy_param_is_output(param_type);
}

/**
 * Writes all the bytes to a socket.
 *
 * @param[in] fd the socket.
 * @param[in] buffer the bytes to write.
 * @param[in] size the number of bytes to write.
 * @return true if all the bytes were written.
 */
static inline bool ta_proxy_write_all(
        int fd,
        const void* buffer,
        size_t size) {

    const uint8_t* bytes = (const uint8_t*) buffer;
    while (size > 0) {
        ssize_t written = send(fd, bytes, size, MSG_NOSIGNAL);
        if (written < 0) {
            if (errno == EINTR)
                continue;

            return false;
        }

        bytes += written;
        size -= (size_t) written;
    }

    return true;
}

/**
 * Reads an exact number of bytes from a socket.
 *
 * @param[in] fd the socket.
 * @param[out] buffer the buffer that receives the bytes.
 * @param[in] size the number of bytes to read.
 * @return true if all the bytes were read. false on error or if the peer closed the socket.
 */
static inline bool ta_proxy_read_all(
        int fd,
        void* buffer,
        size_t size) {

    uint8_t* bytes = (uint8_t*) buffer;
    while (size > 0) {
        ssize_t bytes_read = recv(fd, bytes, size, 0);
        if (bytes_read < 0) {
            if (errno == EINTR)
                continue;

            return false;
        }

        if (bytes_read == 0)
            return false;

        bytes += bytes_read;
        size -= (size_t) bytes_read;
    }

    return true;
}

#ifdef __cplusplus
}
#endif

#endif // TA_PROXY_PROTOCOL_H
