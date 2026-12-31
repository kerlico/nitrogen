# Minimal Apache-2.0 pure-C99 ShangMi (SM2, SM3, SM4-CBC/CTR/GCM, GM/T 0015 X.509v3)
# subset of GmSSL 3 for kerlico/nitrogen `gm-ipsec-tcp`.
# Non-ShangMi algorithms (AES, SHA-1/2/3, ChaCha20, RSA, TLS/TLCP) are omitted so zero
# global symbols collide with sdk/third_party/boringssl (`kerlico-crypto` / `kerlico-ssl`).
enable_language(C)

set(NITROGEN_GMSSL_SOURCES
    src/asn1.c
    src/base64.c
    src/debug.c
    src/digest.c
    src/ec.c
    src/gf128.c
    src/ghash.c
    src/hex.c
    src/pem.c
    src/pkcs8.c
    src/rand.c
    src/sm2_enc.c
    src/sm2_exch.c
    src/sm2_key.c
    src/sm2_sign.c
    src/sm2_z256.c
    src/sm2_z256_table.c
    src/sm3.c
    src/sm3_hmac.c
    src/sm3_kdf.c
    src/sm3_pbkdf2.c
    src/sm4.c
    src/sm4_cbc.c
    src/sm4_ctr.c
    src/sm4_gcm.c
    src/x509_alg.c
    src/x509_cer.c
    src/x509_ext.c
    src/x509_key.c
)

add_library(nitrogen-gmssl STATIC ${NITROGEN_GMSSL_SOURCES})
set_target_properties(nitrogen-gmssl PROPERTIES
    C_STANDARD 99
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF
    C_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
)
target_include_directories(nitrogen-gmssl SYSTEM PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_definitions(nitrogen-gmssl PRIVATE
    DEBUG=0
    _POSIX_C_SOURCE=200809L
    _DEFAULT_SOURCE
    _DARWIN_C_SOURCE
)
if(MSVC)
    target_compile_options(nitrogen-gmssl PRIVATE /W0)
else()
    target_compile_options(nitrogen-gmssl PRIVATE -fvisibility=hidden -w)
endif()
set_source_files_properties(${NITROGEN_GMSSL_SOURCES} PROPERTIES LANGUAGE C)
