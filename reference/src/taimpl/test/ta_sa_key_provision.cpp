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

#include "sa_types.h"
#include "ta_sa.h"
#include "ta_test_helpers.h"
#include "gtest/gtest.h"
#include <vector>

using namespace ta_test_helpers;

namespace {
    struct ProvisionType {
        sa_key_type_ta key_type;
        size_t object_size;
    };

    class TaSaKeyProvisionTruncatedTest : public ::testing::TestWithParam<ProvisionType> {};

    // The input is exactly in_length bytes, so any read past it is caught by sanitizers.
    TEST_P(TaSaKeyProvisionTruncatedTest, failsTruncatedObject) {
        const ProvisionType type = GetParam();
        const std::vector<size_t> lengths = {1, type.object_size / 2, type.object_size - 1};
        for (size_t length : lengths) {
            std::vector<uint8_t> in(length, 0xAA);
            ASSERT_EQ(ta_sa_key_provision(type.key_type, in.data(), in.size(), nullptr, client(), ta_uuid()),
                    SA_STATUS_INVALID_PARAMETER)
                    << "in_length " << length;
        }
    }

    INSTANTIATE_TEST_SUITE_P(TaSaKeyProvisionTruncatedTests, TaSaKeyProvisionTruncatedTest,
            ::testing::Values(
                    ProvisionType{WIDEVINE_OEM_PROVISIONING, sizeof(WidevineOemProvisioning)},
                    ProvisionType{PLAYREADY_MODEL_PROVISIONING, sizeof(PlayReadyProvisioning)},
                    ProvisionType{NETFLIX_PROVISIONING, sizeof(NetflixProvisioning)}));
} // namespace
