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

#include "sa_cenc.h"
#include "sa_rights.h"
#include "sa_ta_types.h"
#include "gtest/gtest.h"
#include "ta.h"
#include <vector>

// Declared here because ta.h has an unbalanced closing brace for C++.
/* extern "C" {
sa_status ta_open_session_handler(void** session_context);
void ta_close_session_handler(void* session_context);
sa_status ta_invoke_command_handler(void* session_context, SA_COMMAND_ID command_id, const uint32_t param_types[4],
        ta_param params[4]);
}
 */
namespace {
    constexpr uint64_t SUBSAMPLE_SIZE = 16;

    // Opens a TA session with a generated AES-128 key and an AES-CBC decrypt cipher context, so that a request with a
    // valid subsample table succeeds. A malformed table is then the only reason for a request to fail.
    class TaInvokeProcessCommonEncryptionTest : public ::testing::Test {
    protected:
        void SetUp() override {
            ASSERT_EQ(ta_open_session_handler(&session_), SA_STATUS_OK);

            sa_key_generate_s key_generate = {};
            key_generate.api_version = API_VERSION;
            key_generate.key = INVALID_HANDLE;
            sa_rights_set_allow_all(&key_generate.rights);
            key_generate.key_type = SA_KEY_TYPE_SYMMETRIC;
            key_generate.key_length = 16;
            const uint32_t key_types[4] = {TEEC_MEMREF_TEMP_INOUT, TEEC_NONE, TEEC_NONE, TEEC_NONE};
            ta_param key_params[4] = {{&key_generate, sizeof(key_generate)}, {nullptr, 0}, {nullptr, 0}, {nullptr, 0}};
            ASSERT_EQ(ta_invoke_command_handler(session_, SA_KEY_GENERATE, key_types, key_params), SA_STATUS_OK);

            uint8_t iv[AES_BLOCK_SIZE] = {};
            sa_crypto_cipher_init_s cipher_init = {};
            cipher_init.api_version = API_VERSION;
            cipher_init.context = INVALID_HANDLE;
            cipher_init.cipher_algorithm = SA_CIPHER_ALGORITHM_AES_CBC;
            cipher_init.cipher_mode = SA_CIPHER_MODE_DECRYPT;
            cipher_init.key = key_generate.key;
            const uint32_t cipher_types[4] = {TEEC_MEMREF_TEMP_INOUT, TEEC_MEMREF_TEMP_INPUT, TEEC_NONE, TEEC_NONE};
            ta_param cipher_params[4] = {{&cipher_init, sizeof(cipher_init)}, {iv, sizeof(iv)}, {nullptr, 0},
                    {nullptr, 0}};
            ASSERT_EQ(ta_invoke_command_handler(session_, SA_CRYPTO_CIPHER_INIT, cipher_types, cipher_params),
                    SA_STATUS_OK);
            cipher_context_ = cipher_init.context;
            key_ = key_generate.key;
        }

        void TearDown() override {
            // SetUp can fail before it creates the session, the key, or the cipher context.
            if (session_ == nullptr)
                return;

            const uint32_t release_types[4] = {TEEC_MEMREF_TEMP_INPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE};
            if (cipher_context_ != INVALID_HANDLE) {
                sa_crypto_cipher_release_s cipher_release = {API_VERSION, cipher_context_};
                ta_param cipher_params[4] = {{&cipher_release, sizeof(cipher_release)}, {nullptr, 0}, {nullptr, 0},
                        {nullptr, 0}};
                EXPECT_EQ(ta_invoke_command_handler(session_, SA_CRYPTO_CIPHER_RELEASE, release_types, cipher_params),
                        SA_STATUS_OK);
            }

            if (key_ != INVALID_HANDLE) {
                sa_key_release_s key_release = {API_VERSION, key_};
                ta_param key_params[4] = {{&key_release, sizeof(key_release)}, {nullptr, 0}, {nullptr, 0},
                        {nullptr, 0}};
                EXPECT_EQ(ta_invoke_command_handler(session_, SA_KEY_RELEASE, release_types, key_params),
                        SA_STATUS_OK);
            }

            ta_close_session_handler(session_);
        }

        // The table holds valid wire entries. table_size is the size that the request reports for the table. It can
        // be smaller than the memory that holds the entries, so a read past table_size gets valid data and the request
        // does not fail for another reason.
        sa_status process(uint64_t subsample_count, size_t table_size, size_t entries = 2) {
            std::vector<sa_subsample_length_s> table(entries, {0, SUBSAMPLE_SIZE});

            sa_process_common_encryption_s command = {};
            command.api_version = API_VERSION;
            command.subsample_count = subsample_count;
            command.context = cipher_context_;
            command.out_buffer_type = SA_BUFFER_TYPE_CLEAR;
            command.in_buffer_type = SA_BUFFER_TYPE_CLEAR;

            std::vector<uint8_t> out(entries * SUBSAMPLE_SIZE);
            std::vector<uint8_t> in(entries * SUBSAMPLE_SIZE);
            ta_param params[4] = {{&command, sizeof(command)}, {table.data(), table_size}, {out.data(), out.size()},
                    {in.data(), in.size()}};
            const uint32_t param_types[4] = {TEEC_MEMREF_TEMP_INOUT, TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT,
                    TEEC_MEMREF_TEMP_INPUT};
            return ta_invoke_command_handler(session_, SA_PROCESS_COMMON_ENCRYPTION, param_types, params);
        }

        void* session_ = nullptr;
        sa_crypto_cipher_context cipher_context_ = INVALID_HANDLE;
        sa_key key_ = INVALID_HANDLE;
    };

    TEST_F(TaInvokeProcessCommonEncryptionTest, acceptsTableWithOneEntry) {
        ASSERT_EQ(process(1, sizeof(sa_subsample_length_s)), SA_STATUS_OK);
    }

    TEST_F(TaInvokeProcessCommonEncryptionTest, acceptsTableWithTwoEntries) {
        ASSERT_EQ(process(2, 2 * sizeof(sa_subsample_length_s)), SA_STATUS_OK);
    }

    // The native entry size sizeof(sa_subsample_length) is 16 bytes on 64-bit targets and 8 bytes on 32-bit targets.
    // The count is the smallest value that makes sizeof(sa_subsample_length) * count wrap to the size of the table.
    // 64-bit: 16 * (2^60 + 1) wraps to 16. 32-bit: 8 * (2^29 + 1) wraps to 8.
    TEST_F(TaInvokeProcessCommonEncryptionTest, subsampleCountWrapsSizeCheck) {
        const uint64_t subsample_count = sizeof(size_t) == 8 ? (1ULL << 60) + 1 : (1ULL << 29) + 1;
        ASSERT_EQ(process(subsample_count, sizeof(sa_subsample_length)), SA_STATUS_INVALID_PARAMETER);
    }

    // On 32-bit targets, sizeof(sa_subsample_length) is 8 and (size_t) ((1ULL << 32) + 1) is 1.
    // A check that uses the native entry size accepts an 8-byte table, but each wire entry is 16 bytes.
    // The count 1 tests the entry size only. The count (1ULL << 32) + 1 also tests the narrowing of the count.
    TEST_F(TaInvokeProcessCommonEncryptionTest, subsampleTableShorterThanWireEntries) {
        for (const uint64_t subsample_count : {1ULL, (1ULL << 32) + 1}) {
            ASSERT_EQ(process(subsample_count, sizeof(sa_subsample_length_s) / 2), SA_STATUS_INVALID_PARAMETER)
                    << "subsample_count = " << subsample_count;
        }
    }

    // The table size is one entry plus one byte. The size divided by the entry size equals the count, so only the
    // remainder check rejects the request.
    TEST_F(TaInvokeProcessCommonEncryptionTest, subsampleTableWithExtraByte) {
        ASSERT_EQ(process(1, sizeof(sa_subsample_length_s) + 1), SA_STATUS_INVALID_PARAMETER);
    }
} // namespace
