/* mvz.h - C ABI over vodozemac (private to matrix-glib)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * This header is NOT installed and NOT introspected.  It is the contract
 * between crypto-shim/src/lib.rs and src/crypto/matrix-crypto-vodozemac.c,
 * and nothing else in matrix-glib may include it: every other caller goes
 * through the MatrixCryptoProvider interface, so a second provider (the
 * planned native C one) can replace vodozemac without touching them.
 *
 * Conventions:
 *  - Objects are opaque; release each with its *_free (NULL is a no-op).
 *  - Fallible calls return MVZ_OK (0) or a negative MVZ_ERR_*, or NULL.
 *    mvz_last_error() then describes the failure (thread-local, never
 *    contains key material, valid until the next mvz call on that thread).
 *  - Returned strings are owned by the caller: release with
 *    mvz_string_free(), which zeroes them.  Returned byte buffers
 *    (plaintexts) are released with mvz_bytes_free(), which also zeroes.
 *  - Pickle keys and raw secret keys are exactly 32 bytes.
 */

#ifndef MVZ_H
#define MVZ_H

#include <stddef.h>
#include <stdint.h>

#define MVZ_OK                (0)
#define MVZ_ERR_INVALID_ARG   (-1)
#define MVZ_ERR_DECODE        (-2)
#define MVZ_ERR_CRYPTO        (-3)
#define MVZ_ERR_PICKLE        (-4)
#define MVZ_ERR_KEY           (-5)
#define MVZ_ERR_UNKNOWN_INDEX (-6)
#define MVZ_ERR_SIGNATURE     (-7)

#define MVZ_KEY_LEN           (32)
#define MVZ_SAS_EMOJI_COUNT   (7)
#define MVZ_SAS_DECIMAL_COUNT (3)

typedef struct MvzAccount              MvzAccount;
typedef struct MvzSession              MvzSession;
typedef struct MvzGroupSession         MvzGroupSession;
typedef struct MvzInboundGroupSession  MvzInboundGroupSession;
typedef struct MvzSas                  MvzSas;
typedef struct MvzEstablishedSas       MvzEstablishedSas;
typedef struct MvzPkDecryption         MvzPkDecryption;
typedef struct MvzHpke                 MvzHpke;

/* general */
const char *mvz_last_error (void);
void        mvz_string_free (char *s);
void        mvz_bytes_free (uint8_t *p, size_t len);
int32_t     mvz_ed25519_verify (const char *public_key_b64, const uint8_t *message,
                                size_t message_len, const char *signature_b64);
/* Ed25519 from a 32-byte seed (cross-signing keys) */
int32_t     mvz_ed25519_public_key (const uint8_t *seed, char **public_key_out);
int32_t     mvz_ed25519_sign (const uint8_t *seed, const uint8_t *message, size_t message_len,
                              char **signature_out);

/* olm account */
MvzAccount *mvz_account_new (void);
void        mvz_account_free (MvzAccount *a);
int32_t     mvz_account_identity_keys (const MvzAccount *a, char **ed25519_out, char **curve25519_out);
int32_t     mvz_account_sign (const MvzAccount *a, const uint8_t *message, size_t message_len,
                              char **signature_out);
size_t      mvz_account_max_one_time_keys (const MvzAccount *a);
int32_t     mvz_account_generate_one_time_keys (MvzAccount *a, size_t count);
int32_t     mvz_account_one_time_keys (const MvzAccount *a, char **json_out);
int32_t     mvz_account_generate_fallback_key (MvzAccount *a);
int32_t     mvz_account_fallback_key (const MvzAccount *a, char **json_out);
int32_t     mvz_account_forget_fallback_key (MvzAccount *a);
int32_t     mvz_account_mark_keys_as_published (MvzAccount *a);
int32_t     mvz_account_pickle (const MvzAccount *a, const uint8_t *pickle_key, char **pickle_out);
MvzAccount *mvz_account_unpickle (const char *pickle, const uint8_t *pickle_key);
MvzSession *mvz_account_create_outbound_session (const MvzAccount *a, const char *their_identity_key,
                                                 const char *their_one_time_key);
/* MSC3814 dehydrated devices (ChaCha20-Poly1305 under a 32-byte key) */
int32_t     mvz_account_to_dehydrated_device (const MvzAccount *a, const uint8_t *key,
                                              char **ciphertext_out, char **nonce_out);
MvzAccount *mvz_account_from_dehydrated_device (const char *ciphertext, const char *nonce,
                                                const uint8_t *key);
MvzSession *mvz_account_create_inbound_session (MvzAccount *a, const char *their_identity_key,
                                                const char *prekey_message_b64,
                                                uint8_t **plaintext_out, size_t *plaintext_len_out);

/* olm session */
void        mvz_session_free (MvzSession *s);
int32_t     mvz_session_id (const MvzSession *s, char **id_out);
int32_t     mvz_session_matches_prekey (const MvzSession *s, const char *prekey_message_b64);
int32_t     mvz_session_encrypt (MvzSession *s, const uint8_t *plaintext, size_t plaintext_len,
                                 uint32_t *type_out, char **ciphertext_out);
int32_t     mvz_session_decrypt (MvzSession *s, uint32_t message_type, const char *ciphertext_b64,
                                 uint8_t **plaintext_out, size_t *plaintext_len_out);
int32_t     mvz_session_pickle (const MvzSession *s, const uint8_t *pickle_key, char **pickle_out);
MvzSession *mvz_session_unpickle (const char *pickle, const uint8_t *pickle_key);

/* megolm outbound */
MvzGroupSession *mvz_group_session_new (void);
void             mvz_group_session_free (MvzGroupSession *g);
int32_t          mvz_group_session_id (const MvzGroupSession *g, char **id_out);
uint32_t         mvz_group_session_message_index (const MvzGroupSession *g);
int32_t          mvz_group_session_key (const MvzGroupSession *g, char **key_out);
int32_t          mvz_group_session_encrypt (MvzGroupSession *g, const uint8_t *plaintext,
                                            size_t plaintext_len, char **ciphertext_out);
int32_t          mvz_group_session_pickle (const MvzGroupSession *g, const uint8_t *pickle_key,
                                           char **pickle_out);
MvzGroupSession *mvz_group_session_unpickle (const char *pickle, const uint8_t *pickle_key);

/* megolm inbound */
MvzInboundGroupSession *mvz_inbound_group_session_new (const char *session_key_b64);
MvzInboundGroupSession *mvz_inbound_group_session_import (const char *exported_key_b64);
void                    mvz_inbound_group_session_free (MvzInboundGroupSession *g);
int32_t                 mvz_inbound_group_session_id (const MvzInboundGroupSession *g, char **id_out);
uint32_t                mvz_inbound_group_session_first_known_index (const MvzInboundGroupSession *g);
int32_t                 mvz_inbound_group_session_decrypt (MvzInboundGroupSession *g,
                                                           const char *ciphertext_b64,
                                                           uint8_t **plaintext_out,
                                                           size_t *plaintext_len_out,
                                                           uint32_t *message_index_out);
int32_t                 mvz_inbound_group_session_export_at (MvzInboundGroupSession *g, uint32_t index,
                                                             char **exported_out);
int32_t                 mvz_inbound_group_session_pickle (const MvzInboundGroupSession *g,
                                                          const uint8_t *pickle_key, char **pickle_out);
MvzInboundGroupSession *mvz_inbound_group_session_unpickle (const char *pickle, const uint8_t *pickle_key);

/* SAS verification */
MvzSas            *mvz_sas_new (void);
void               mvz_sas_free (MvzSas *s);
int32_t            mvz_sas_public_key (const MvzSas *s, char **key_out);
MvzEstablishedSas *mvz_sas_diffie_hellman (MvzSas *s, const char *their_public_key);
void               mvz_established_sas_free (MvzEstablishedSas *s);
int32_t            mvz_established_sas_emoji (const MvzEstablishedSas *s, const char *info, uint8_t *out);
int32_t            mvz_established_sas_decimals (const MvzEstablishedSas *s, const char *info, uint16_t *out);
int32_t            mvz_established_sas_calculate_mac (const MvzEstablishedSas *s, const char *input,
                                                      const char *info, char **mac_out);
int32_t            mvz_established_sas_verify_mac (const MvzEstablishedSas *s, const char *input,
                                                   const char *info, const char *mac_b64);

/* pk encryption (key backup) */
MvzPkDecryption *mvz_pk_decryption_new (void);
MvzPkDecryption *mvz_pk_decryption_from_secret_key (const uint8_t *secret_key);
void             mvz_pk_decryption_free (MvzPkDecryption *d);
int32_t          mvz_pk_decryption_public_key (const MvzPkDecryption *d, char **key_out);
int32_t          mvz_pk_decryption_secret_key (const MvzPkDecryption *d, uint8_t *out);
int32_t          mvz_pk_decryption_decrypt (const MvzPkDecryption *d, const char *ciphertext_b64,
                                            const char *mac_b64, const char *ephemeral_b64,
                                            uint8_t **plaintext_out, size_t *plaintext_len_out);
int32_t          mvz_pk_encrypt (const char *public_key_b64, const uint8_t *plaintext,
                                 size_t plaintext_len, char **ciphertext_out, char **mac_out,
                                 char **ephemeral_out);

/* HPKE secure channel (MSC4388, info "MATRIX_QR_CODE_LOGIN").  One handle
 * per side walks: generator Recipient -accept-> -respond-> Established;
 * scanner Sender -initiate-> -finish-> Established.  A failed transition
 * leaves the handle spent (later calls fail with MVZ_ERR_INVALID_ARG). */
MvzHpke *mvz_hpke_new_recipient (void);
MvzHpke *mvz_hpke_new_sender (void);
void     mvz_hpke_free (MvzHpke *h);
int32_t  mvz_hpke_public_key (const MvzHpke *h, char **key_out);
int32_t  mvz_hpke_sender_initiate (MvzHpke *h, const char *their_public_key, const uint8_t *plaintext,
                                   size_t plaintext_len, const uint8_t *aad, size_t aad_len,
                                   char **message_out);
int32_t  mvz_hpke_recipient_accept (MvzHpke *h, const char *message_b64, const uint8_t *aad, size_t aad_len,
                                    uint8_t **plaintext_out, size_t *plaintext_len_out);
int32_t  mvz_hpke_recipient_respond (MvzHpke *h, const uint8_t *plaintext, size_t plaintext_len,
                                     const uint8_t *aad, size_t aad_len, char **message_out);
int32_t  mvz_hpke_sender_finish (MvzHpke *h, const char *message_b64, const uint8_t *aad, size_t aad_len,
                                 uint8_t **plaintext_out, size_t *plaintext_len_out);
int32_t  mvz_hpke_check_code (const MvzHpke *h, uint8_t *out);
int32_t  mvz_hpke_seal (MvzHpke *h, const uint8_t *plaintext, size_t plaintext_len, const uint8_t *aad,
                        size_t aad_len, char **message_out);
int32_t  mvz_hpke_open (MvzHpke *h, const char *message_b64, const uint8_t *aad, size_t aad_len,
                        uint8_t **plaintext_out, size_t *plaintext_len_out);

#endif /* MVZ_H */
