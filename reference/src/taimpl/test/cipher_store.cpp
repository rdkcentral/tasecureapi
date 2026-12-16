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

#include "cipher_store.h" // NOLINT
#include "porting/memory.h"
#include "sa_rights.h"
#include "stored_key.h"
#include "ta_test_helpers.h"
#include "gtest/gtest.h"
#include <cstdint>
#include <memory>
#include <vector>

#if defined(__SANITIZE_ADDRESS__)
#define ADDRESS_SANITIZER 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define ADDRESS_SANITIZER 1
#endif
#endif

using namespace ta_test_helpers;

namespace {
    stored_key_t* import_symmetric_key() {
        sa_rights rights;
        sa_rights_set_allow_all(&rights);

        sa_type_parameters type_parameters;
        memory_memset_unoptimizable(&type_parameters, 0, sizeof(type_parameters));
        std::vector<uint8_t> const clear_key(16, 0x01);
        stored_key_t* stored_key = nullptr;
        if (stored_key_import(&stored_key, &rights, SA_KEY_TYPE_SYMMETRIC, &type_parameters, clear_key.size(),
                    clear_key.data(), clear_key.size()) != SA_STATUS_OK)
            return nullptr;

        return stored_key;
    }

    TEST(CipherStoreAddAsymmetricKey, setsOaepParameters) {
        std::shared_ptr<cipher_store_t> const store(cipher_store_init(32), cipher_store_shutdown);
        ASSERT_NE(store, nullptr);

        stored_key_t* stored_key = import_symmetric_key();
        ASSERT_NE(stored_key, nullptr);

        std::vector<uint8_t> label(16, 0x02);
        sa_cipher_parameters_rsa_oaep const parameters = {SA_DIGEST_ALGORITHM_SHA256, SA_DIGEST_ALGORITHM_SHA1,
                label.data(), label.size()};
        sa_crypto_cipher_context context = INVALID_HANDLE;
        sa_status status = cipher_store_add_asymmetric_key(&context, store.get(), SA_CIPHER_ALGORITHM_RSA_OAEP,
                SA_CIPHER_MODE_DECRYPT, stored_key, &parameters, ta_uuid());
        if (status != SA_STATUS_OK)
            stored_key_free(stored_key);

        ASSERT_EQ(status, SA_STATUS_OK);
        ASSERT_NE(context, INVALID_HANDLE);

        cipher_t* cipher = nullptr;
        ASSERT_EQ(cipher_store_acquire_exclusive(&cipher, store.get(), context, ta_uuid()), SA_STATUS_OK);
        sa_digest_algorithm digest_algorithm;
        sa_digest_algorithm mgf1_digest_algorithm;
        const void* stored_label = nullptr;
        size_t stored_label_length = 0;
        status = cipher_get_oaep_parameters(cipher, &digest_algorithm, &mgf1_digest_algorithm, &stored_label,
                &stored_label_length);
        cipher_store_release_exclusive(store.get(), context, cipher, ta_uuid());

        ASSERT_EQ(status, SA_STATUS_OK);
        ASSERT_EQ(digest_algorithm, SA_DIGEST_ALGORITHM_SHA256);
        ASSERT_EQ(mgf1_digest_algorithm, SA_DIGEST_ALGORITHM_SHA1);
        ASSERT_EQ(std::vector<uint8_t>(static_cast<const uint8_t*>(stored_label),
                          static_cast<const uint8_t*>(stored_label) + stored_label_length),
                label);
    }

    TEST(CipherStoreAddAsymmetricKey, treatsEmptyOaepLabelAsNoLabel) {
        std::shared_ptr<cipher_store_t> const store(cipher_store_init(32), cipher_store_shutdown);
        ASSERT_NE(store, nullptr);

        stored_key_t* stored_key = import_symmetric_key();
        ASSERT_NE(stored_key, nullptr);

        uint8_t label_buffer[1] = {0};
        sa_cipher_parameters_rsa_oaep const parameters = {SA_DIGEST_ALGORITHM_SHA256, SA_DIGEST_ALGORITHM_SHA256,
                label_buffer, 0};
        sa_crypto_cipher_context context = INVALID_HANDLE;
        sa_status status = cipher_store_add_asymmetric_key(&context, store.get(), SA_CIPHER_ALGORITHM_RSA_OAEP,
                SA_CIPHER_MODE_DECRYPT, stored_key, &parameters, ta_uuid());
        if (status != SA_STATUS_OK)
            stored_key_free(stored_key);

        ASSERT_EQ(status, SA_STATUS_OK);

        cipher_t* cipher = nullptr;
        ASSERT_EQ(cipher_store_acquire_exclusive(&cipher, store.get(), context, ta_uuid()), SA_STATUS_OK);
        sa_digest_algorithm digest_algorithm;
        sa_digest_algorithm mgf1_digest_algorithm;
        const void* stored_label = label_buffer;
        size_t stored_label_length = 1;
        status = cipher_get_oaep_parameters(cipher, &digest_algorithm, &mgf1_digest_algorithm, &stored_label,
                &stored_label_length);
        cipher_store_release_exclusive(store.get(), context, cipher, ta_uuid());

        ASSERT_EQ(status, SA_STATUS_OK);
        ASSERT_EQ(stored_label, nullptr);
        ASSERT_EQ(stored_label_length, 0);
    }

    TEST(CipherStoreAddAsymmetricKey, failedOaepLabelCopyLeavesKeyWithCaller) {
#ifdef ADDRESS_SANITIZER
        GTEST_SKIP() << "AddressSanitizer reports an allocation this large as an error";
#endif
        if (sizeof(size_t) < 8)
            GTEST_SKIP() << "An allocation of SIZE_MAX / 2 bytes can succeed on 32-bit platforms";

        std::shared_ptr<cipher_store_t> const store(cipher_store_init(32), cipher_store_shutdown);
        ASSERT_NE(store, nullptr);

        stored_key_t* stored_key = import_symmetric_key();
        ASSERT_NE(stored_key, nullptr);

        // Claim a label length that cannot be allocated, so copying the label fails.
        // The buffer itself is never read.
        uint8_t label_buffer[1] = {0};
        sa_cipher_parameters_rsa_oaep const parameters = {SA_DIGEST_ALGORITHM_SHA256, SA_DIGEST_ALGORITHM_SHA256,
                label_buffer, SIZE_MAX / 2};
        sa_crypto_cipher_context context = INVALID_HANDLE;
        sa_status const status = cipher_store_add_asymmetric_key(&context, store.get(), SA_CIPHER_ALGORITHM_RSA_OAEP,
                SA_CIPHER_MODE_DECRYPT, stored_key, &parameters, ta_uuid());
        ASSERT_NE(status, SA_STATUS_OK);
        ASSERT_EQ(context, INVALID_HANDLE);

        // The caller still owns the key. If the store also held it, the store shutdown would free it again.
        stored_key_free(stored_key);
    }
} // namespace
