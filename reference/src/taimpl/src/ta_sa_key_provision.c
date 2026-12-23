/*
 * Copyright 2020-2026 Comcast Cable Communications Management, LLC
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

#include "client_store.h"
#include "common.h"
#include "key_store.h"
#include "key_type.h"
#include "log.h"
#include "porting/memory.h"
#include "rights.h"
#include "soc_key_container.h"
#include "ta_sa.h"
#include <string.h>


sa_status ta_sa_key_provision_widevine(
    const void* in,
    const void* parameters,
    client_t* client,
    const sa_uuid* caller_uuid) {

    if (in == NULL) {
        ERROR("NULL in");
        return SA_STATUS_NULL_PARAMETER;
    }

    if (parameters == NULL) {
        ERROR("NULL parameters");
        return SA_STATUS_NULL_PARAMETER;
    }

    if (client == NULL) {
        ERROR("NULL client");
        return SA_STATUS_NULL_PARAMETER;
    }

    if (caller_uuid == NULL) {
        ERROR("NULL caller_uuid");
        return SA_STATUS_NULL_PARAMETER;
    }
      
    sa_status status = SA_STATUS_OK;
    stored_key_t* stored_key = NULL;

    /* TODO SoC Vendor:
     * Parse the FKPS key container.
     * Authenticate the SoC key container.
     * Obtain the clear provisioning key(s).
     * Check that the entitled TAs allowed to use the key match the TA which the keys are being provided to.
     * Provide/write the provisioning key(s) to the corresponding TA.
     */
    const void* encryptKey = ((WidevineOemProvisioning*)in)->oemDevicePrivateKey;
    const size_t encryptKeyLen  = ((WidevineOemProvisioning*)in)->oemDevicePrivateKeyLength;
	      
    do {
        /* The code provided here is only for demo purposes and does not provide a complete
         * provisioning implementation.
         * This code just provides an example to get an stored key,
         * it contains decrypted key which is stored_key->key,stored_key->key_length,
         * and other attributes.
         */
         status = soc_kc_unwrap(&stored_key, encryptKey, encryptKeyLen, (void*)parameters);
         if (status != SA_STATUS_OK) {
             ERROR("soc_kc_unwrap failed");
             break;
         }
    } while(false);
    stored_key_free(stored_key);

    /* TODO SoC Vendor:here just provide an example to get certificate data,
     * how to use it is all up to SOC vendor.
     */
    {
        void *oemDeviceCertificate =
             ((WidevineOemProvisioning*)in)->oemDeviceCertificate;
        size_t oemDeviceCertificateLength =
             ((WidevineOemProvisioning*)in)->oemDeviceCertificateLength;
        INFO("oemDeviceCertificate:0x%x, oemDeviceCertificateLength:%d",
             oemDeviceCertificate, oemDeviceCertificateLength);
    }

    return status;
}

sa_status ta_sa_key_provision_playready(
    const void* in,
    const void* parameters,
    client_t* client,
    const sa_uuid* caller_uuid) {

    if (in == NULL) {
        ERROR("NULL in");
        return SA_STATUS_NULL_PARAMETER;
    }

    if (parameters == NULL) {
        ERROR("NULL parameters");
        return SA_STATUS_NULL_PARAMETER;
    }

    if (client == NULL) {
        ERROR("NULL client");
        return SA_STATUS_NULL_PARAMETER;
    }

    if (caller_uuid == NULL) {
        ERROR("NULL caller_uuid");
        return SA_STATUS_NULL_PARAMETER;
    }

    sa_status status = SA_STATUS_OK;
    stored_key_t* stored_key = NULL;

    /* TODO SoC Vendor:
     * Parse the FKPS key container.
     * Authenticate the SoC key container.
     * Obtain the clear provisioning key(s).
     * Check that the entitled TAs allowed to use the key match the TA which the keys are being provided to.
     * Provide/write the provisioning key(s) to the corresponding TA.
     */
    const void *encryptKey = ((PlayReadyProvisioning*)in)->privateKey;
    const size_t encryptKeyLen  = ((PlayReadyProvisioning*)in)->privateKeyLength;

    do {
        /* The code provided here is only for demo purposes and does not provide a complete
         * provisioning implementation.
         * This code just provides an example to get an stored key,
         * it contains decrypted key which is stored_key->key,stored_key->key_length,
         * and other attributes.
         */
         status = soc_kc_unwrap(&stored_key, encryptKey, encryptKeyLen, (void*)parameters);
         if (status != SA_STATUS_OK) {
             ERROR("soc_kc_unwrap failed");
             break;
         }
    } while(false);
    stored_key_free(stored_key);

    /* TODO SoC Vendor:here just provide an example to get certificate data
     * and model type. How to use them is all up to SOC vendor.
     */
    {
        void *modelCertificate =
             ((PlayReadyProvisioning*)in)->modelCertificate;
        size_t modelCertificateLength =
             ((PlayReadyProvisioning*)in)->modelCertificateLength;
        INFO("modelCertificate:0x%x, modelCertificateLength:%d",
             modelCertificate, modelCertificateLength);
        INFO("Model type : %s",
             (((PlayReadyProvisioning*)in)->modelType == PLAYREADY_MODEL_2K)?
             "model 2000" :
             ((((PlayReadyProvisioning*)in)->modelType == PLAYREADY_MODEL_3K)?
             "model 3000":
             "No such model type"));
    }
    
    return status;      
}

sa_status ta_sa_key_provision_netflix(
    const void* in,
    const void* parameters,
    client_t* client,
    const sa_uuid* caller_uuid) {
    
    if (in == NULL) {
        ERROR("NULL in");
        return SA_STATUS_NULL_PARAMETER;
    }

    if (parameters == NULL) {
        ERROR("NULL parameters");
        return SA_STATUS_NULL_PARAMETER;
    }

    if (client == NULL) {
        ERROR("NULL client");
        return SA_STATUS_NULL_PARAMETER;
    }

    if (caller_uuid == NULL) {
        ERROR("NULL caller_uuid");
        return SA_STATUS_NULL_PARAMETER;
    }
 
    sa_status status = SA_STATUS_OK;
    stored_key_t* stored_key = NULL;

    /* TODO SoC Vendor:
     * Parse the FKPS key container.
     * Authenticate the SoC key container.
     * Obtain the clear provisioning key(s).
     * Check that the entitled TAs allowed to use the key match the TA which the keys are being provided to.
     * Provide/write the provisioning key(s) to the corresponding TA.
     */
    const void   *encryptionKey = ((NetflixProvisioning*)in)->encryptionKey;
    const size_t encryptionKeyLen = ((NetflixProvisioning*)in)->encryptionKeyLength;
    const void*  hmac = ((NetflixProvisioning*)in)->hmacKey;
    const size_t hmacLen = ((NetflixProvisioning*)in)->hmacKeyLength;
    const void*  wrappingKey = ((NetflixProvisioning*)in)->wrappingKey;
    const size_t wrappingKeyLen = ((NetflixProvisioning*)in)->wrappingKeyLength;
    INFO("encryptionKey:0x%x, encryptionKeyLen:%d",
          encryptionKey, encryptionKeyLen);
    INFO("hmac:0x%x, hmacLen:%d",
          hmac, hmacLen);
    INFO("wrappingKey:0x%x, wrappingKeyLen:%d",
          wrappingKey, wrappingKeyLen);

    do {
        /* The code provided here is only for demo purposes and does not provide a complete
         * provisioning implementation.
         * This code just provides an example to get an stored key,
         * it contains decrypted key which is stored_key->key,stored_key->key_length,
         * and other attributes.
         */
         status = soc_kc_unwrap(&stored_key, encryptionKey, encryptionKeyLen, (void*)parameters);
         if (status != SA_STATUS_OK) {
             ERROR("soc_kc_unwrap failed");
             break;
         }
    } while(false);
    stored_key_free(stored_key);

    /* TODO SoC Vendor:here just provide an example to pass ESN data,
     * how to use it is all up to SOC vendor.
     */
    {
        void *esn = ((NetflixProvisioning*)in)->esnContainer;
        size_t esnLength = ((NetflixProvisioning*)in)->esnContainerLength;
        INFO("esn:0x%x, esnLength:%d", esn, esnLength);
    }
    
    return status;      
}

#define PROVISION_MAX_BUFFERS 4

// Upper bound for one nested provisioning buffer (an SoC key container or a certificate). This is an estimate
// with headroom: the tests use 4 KB certificates and an RSA-4096 SoC container is a few KB. With at most
// PROVISION_MAX_BUFFERS buffers, the total is bounded by 4 * 16 KiB.
#define PROVISION_MAX_BUFFER_SIZE 16384

// A buffer that a provisioning object references through a pointer and a length.
typedef struct {
    void** buffer;
    unsigned int length;
} provision_buffer_t;

static size_t provision_object_size(sa_key_type_ta ta_key_type) {
    switch (ta_key_type) {
        case WIDEVINE_OEM_PROVISIONING:
            return sizeof(WidevineOemProvisioning);

        case PLAYREADY_MODEL_PROVISIONING:
            return sizeof(PlayReadyProvisioning);

        case NETFLIX_PROVISIONING:
            return sizeof(NetflixProvisioning);

        default:
            return 0;
    }
}

// Lists the referenced buffers of a provisioning object. The object must be at least
// provision_object_size(ta_key_type) bytes. Returns the number of buffers.
static size_t provision_get_buffers(
    sa_key_type_ta ta_key_type,
    void* object,
    provision_buffer_t buffers[PROVISION_MAX_BUFFERS]) {

    switch (ta_key_type) {
        case WIDEVINE_OEM_PROVISIONING: {
            WidevineOemProvisioning* widevine = object;
            buffers[0] = (provision_buffer_t) {&widevine->oemDevicePrivateKey, widevine->oemDevicePrivateKeyLength};
            buffers[1] = (provision_buffer_t) {&widevine->oemDeviceCertificate, widevine->oemDeviceCertificateLength};
            return 2;
        }

        case PLAYREADY_MODEL_PROVISIONING: {
            PlayReadyProvisioning* playready = object;
            buffers[0] = (provision_buffer_t) {&playready->privateKey, playready->privateKeyLength};
            buffers[1] = (provision_buffer_t) {&playready->modelCertificate, playready->modelCertificateLength};
            return 2;
        }

        case NETFLIX_PROVISIONING: {
            NetflixProvisioning* netflix = object;
            buffers[0] = (provision_buffer_t) {&netflix->encryptionKey, netflix->encryptionKeyLength};
            buffers[1] = (provision_buffer_t) {&netflix->hmacKey, netflix->hmacKeyLength};
            buffers[2] = (provision_buffer_t) {&netflix->wrappingKey, netflix->wrappingKeyLength};
            buffers[3] = (provision_buffer_t) {&netflix->esnContainer, netflix->esnContainerLength};
            return 4;
        }

        default:
            return 0;
    }
}

// Replaces the caller pointer with a pointer to a secure copy of the buffer.
static sa_status provision_copy_buffer(const provision_buffer_t* provision_buffer) {
    if (*provision_buffer->buffer == NULL || provision_buffer->length == 0) {
        ERROR("NULL or empty provisioning buffer");
        return SA_STATUS_NULL_PARAMETER;
    }

    // The pointer comes from the caller. Check the complete range before the copy reads it.
    if (!memory_is_valid_clear(*provision_buffer->buffer, provision_buffer->length)) {
        ERROR("memory_is_valid_clear failed");
        return SA_STATUS_INVALID_PARAMETER;
    }

    void* copy = memory_secure_alloc(provision_buffer->length);
    if (copy == NULL) {
        ERROR("memory_secure_alloc failed");
        return SA_STATUS_INTERNAL_ERROR;
    }

    memcpy(copy, *provision_buffer->buffer, provision_buffer->length);
    *provision_buffer->buffer = copy;
    return SA_STATUS_OK;
}

static sa_status ta_sa_key_provision_dispatch(
    sa_key_type_ta ta_key_type,
    const void* in,
    const void* parameters,
    ta_client client_slot,
    const sa_uuid* caller_uuid) {

    sa_status status = SA_STATUS_OK;
    client_store_t* client_store = client_store_global();
    client_t* client = NULL;
	 	
    do {
       status = client_store_acquire(&client, client_store, client_slot, caller_uuid); 
       if (status != SA_STATUS_OK) {
           ERROR("client_store_acquire failed");
           break;
       }

       switch(ta_key_type) {
           case WIDEVINE_OEM_PROVISIONING:
                status = ta_sa_key_provision_widevine(in, parameters, client, caller_uuid);
                break;
           case PLAYREADY_MODEL_PROVISIONING:
                status = ta_sa_key_provision_playready(in, parameters, client, caller_uuid);
                break;
           case NETFLIX_PROVISIONING:
                status = ta_sa_key_provision_netflix(in, parameters, client, caller_uuid);
                break;
           default:
                ERROR("unknown key provisioning type");
                break;
	}
    } while (false);

    client_store_release(client_store, client_slot, client, caller_uuid);

    return status;
}

sa_status ta_sa_key_provision(
    sa_key_type_ta ta_key_type,
    const void* in,
    const size_t in_length,
    const void* parameters,
    ta_client client_slot,
    const sa_uuid* caller_uuid) {

    if (in == NULL || in_length == 0) {
        ERROR("NULL in");
        return SA_STATUS_NULL_PARAMETER;
    }

    if (in_length <= 0) {
        ERROR("Invalid in_length");
        return SA_STATUS_INVALID_KEY_FORMAT;
    }

    if (caller_uuid == NULL) {
        ERROR("NULL caller_uuid");
        return SA_STATUS_NULL_PARAMETER;
    }

    const size_t required_length = provision_object_size(ta_key_type);
    if (required_length == 0) {
        ERROR("unknown key provisioning type");
        return SA_STATUS_INVALID_PARAMETER;
    }

    if (in_length < required_length) {
        ERROR("in_length is too small for the provisioning type");
        return SA_STATUS_INVALID_PARAMETER;
    }

    // Cache the provisioning object to prevent Time-of-check Time-of-use errors on shared memory.
    // Only required_length bytes belong to the object; padding in the input is ignored.
    void* object = memory_secure_alloc(required_length);
    if (object == NULL) {
        ERROR("memory_secure_alloc failed");
        return SA_STATUS_INTERNAL_ERROR;
    }

    memcpy(object, in, required_length);

    // The cached object still points to caller memory. Cache the referenced buffers too.
    provision_buffer_t buffers[PROVISION_MAX_BUFFERS];
    const size_t buffers_count = provision_get_buffers(ta_key_type, object, buffers);

    // Reject oversize buffers before any copy starts.
    sa_status status = SA_STATUS_OK;
    for (size_t i = 0; i < buffers_count; i++) {
        if (buffers[i].length > PROVISION_MAX_BUFFER_SIZE) {
            ERROR("Invalid provisioning buffer length");
            status = SA_STATUS_INVALID_PARAMETER;
            break;
        }
    }

    size_t copied_count = 0;
    for (; status == SA_STATUS_OK && copied_count < buffers_count; copied_count++) {
        status = provision_copy_buffer(&buffers[copied_count]);
        if (status != SA_STATUS_OK) {
            break;
        }
    }

    if (status == SA_STATUS_OK) {
        status = ta_sa_key_provision_dispatch(ta_key_type, object, parameters, client_slot, caller_uuid);
    }

    for (size_t i = 0; i < copied_count; i++) {
        memory_memset_unoptimizable(*buffers[i].buffer, 0, buffers[i].length);
        memory_secure_free(*buffers[i].buffer);
    }

    memory_memset_unoptimizable(object, 0, required_length);
    memory_secure_free(object);
    return status;
}
