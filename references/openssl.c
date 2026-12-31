/*
 * TEST-T084: ask libcrypto about each part `rssig-references extract` wrote.
 *
 * Usage: openssl-driver <directory>. Reads <directory>/jobs.tsv, one part a
 * line (the columns are in src/cases.rs, `Job`), and prints one line for each:
 * its number, the step that refused it or `accept`, and OpenSSL's reason. A
 * part with no line has no answer, which the comparison never reads as a
 * refusal. The settings are in docs/testing.md, "Reference harness".
 */
#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ts.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { COLUMNS = 13 };
/* What a path is asked in one pass: everything but revocation, revocation
 * alone at a time of its own, or nothing (--integrity-only). */
enum mode { PATH, REVOCATION, NOTHING };

static const char *directory;
static enum mode mode;
static int x509_error;

static void die(const char *what) {
    fprintf(stderr, "openssl-driver: %s\n", what);
    exit(2);
}

/* libcrypto reports a lack of memory as one more refusal, so it ends the
 * driver before libcrypto hears of it. */
static void *allocate(size_t size, const char *file, int line) {
    void *found = size == 0 ? NULL : malloc(size);

    (void)file;
    (void)line;
    if (found == NULL && size != 0)
        die("out of memory");
    return found;
}

static void *reallocate(void *old, size_t size, const char *file, int line) {
    void *found;

    (void)file;
    (void)line;
    if (size == 0) {
        free(old);
        return NULL;
    }
    found = realloc(old, size);
    if (found == NULL)
        die("out of memory");
    return found;
}

static void release(void *old, const char *file, int line) {
    (void)file;
    (void)line;
    free(old);
}

static int judged(int ok, X509_STORE_CTX *context) {
    int error = X509_STORE_CTX_get_error(context);
    if (ok)
        return 1;
    if (mode == NOTHING
        || (mode == REVOCATION
            && (error == X509_V_ERR_CERT_HAS_EXPIRED || error == X509_V_ERR_CERT_NOT_YET_VALID))) {
        X509_STORE_CTX_set_error(context, X509_V_OK);
        return 1;
    }
    if (x509_error == X509_V_OK)
        x509_error = error;
    return 0;
}

static unsigned char *blob(const char *name, long *length) {
    char path[4096];
    FILE *file;
    unsigned char *bytes;

    snprintf(path, sizeof(path), "%s/blobs/%s", directory, name);
    file = fopen(path, "rb");
    if (file == NULL || fseek(file, 0, SEEK_END) != 0 || (*length = ftell(file)) < 0)
        die(path);
    rewind(file);
    bytes = malloc(*length + 1);
    if (bytes == NULL || fread(bytes, 1, *length, file) != (size_t)*length)
        die(path);
    fclose(file);
    return bytes;
}

/* Each root or CRL of a comma-separated list, DER or a PEM bundle. One that
 * libcrypto cannot read is left out, as if it were not configured. */
static void load(X509_STORE *store, char *names, int crls) {
    char *name, *rest = NULL;

    for (name = strtok_r(names, ",", &rest); name != NULL; name = strtok_r(NULL, ",", &rest)) {
        long length;
        unsigned char *bytes = blob(name, &length);
        BIO *bio = BIO_new_mem_buf(bytes, (int)length);
        int pem = length > 0 && bytes[0] != 0x30;

        do {
            if (crls) {
                X509_CRL *crl = pem ? PEM_read_bio_X509_CRL(bio, NULL, NULL, NULL) : d2i_X509_CRL_bio(bio, NULL);
                if (crl == NULL)
                    break;
                X509_STORE_add_crl(store, crl);
                X509_CRL_free(crl);
            } else {
                X509 *root = pem ? PEM_read_bio_X509(bio, NULL, NULL, NULL) : d2i_X509_bio(bio, NULL);
                if (root == NULL)
                    break;
                X509_STORE_add_cert(store, root);
                X509_free(root);
            }
        } while (pem);
        BIO_free(bio);
        free(bytes);
    }
    ERR_clear_error();
}

static X509_STORE *store_for(const char *roots, const char *crls, long long at, enum mode asked) {
    X509_STORE *store = X509_STORE_new();
    X509_VERIFY_PARAM *param = X509_STORE_get0_param(store);
    /* A configured root is an anchor whether it is self-signed or not, and
     * rssig processes certificate policies, which libcrypto does when asked; and
     * its user-initial-policy-set is anyPolicy (PATH-027). libcrypto takes an
     * empty one for no acceptable policy once a path requires one. */
    unsigned long flags = X509_V_FLAG_PARTIAL_CHAIN | X509_V_FLAG_POLICY_CHECK;
    char *copy;

    if (asked == REVOCATION)
        flags |= X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL | X509_V_FLAG_EXTENDED_CRL_SUPPORT;
    X509_STORE_set_flags(store, flags);
    X509_VERIFY_PARAM_add0_policy(param, OBJ_nid2obj(NID_any_policy));
    X509_VERIFY_PARAM_set_time(param, (time_t)at);
    X509_STORE_set_verify_cb(store, judged);
    copy = strdup(roots);
    load(store, copy, 0);
    free(copy);
    if (asked == REVOCATION) {
        copy = strdup(crls);
        load(store, copy, 1);
        free(copy);
    }
    mode = asked;
    x509_error = X509_V_OK;
    return store;
}

static void answer(const char *number, const char *step, const char *reason) {
    printf("%s\t%s\t%s\n", number, step, reason);
}

static const char *library_reason(void) {
    static char text[256];
    unsigned long error = ERR_peek_last_error();
    const char *reason = ERR_reason_error_string(error);

    if (reason != NULL)
        return reason;
    ERR_error_string_n(error, text, sizeof(text));
    return text;
}

static const char *path_reason(void) {
    return x509_error == X509_V_OK ? library_reason() : X509_verify_cert_error_string(x509_error);
}

/* The path of `leaf`, in one pass. */
static int path_holds(X509 *leaf, STACK_OF(X509) *untrusted, const char *roots, const char *crls,
    long long at, enum mode asked) {
    X509_STORE *store = store_for(roots, crls, at, asked);
    X509_STORE_CTX *context = X509_STORE_CTX_new();
    int ok = X509_STORE_CTX_init(context, store, leaf, untrusted) == 1 && X509_verify_cert(context) == 1;

    X509_STORE_CTX_free(context);
    X509_STORE_free(store);
    return ok;
}

/* libcrypto has no call that verifies a countersignature, and CMS_verify asks
 * for the contentType a countersignature must not have. PKCS7_signatureVerify
 * checks what stands in it. The signer is found as in any PKCS #7. */
static X509 *countersigner(char **field, STACK_OF(X509) **embedded) {
    long length, content_length;
    unsigned char *der = blob(field[2], &length);
    unsigned char *content = blob(field[3], &content_length);
    const unsigned char *at = der;
    PKCS7 *signed_data = d2i_PKCS7(NULL, &at, length);
    STACK_OF(X509) *signers = NULL;
    BIO *source = BIO_new_mem_buf(content, (int)content_length), *digests = NULL;
    X509 *signer = NULL;
    char buffer[4096];

    if (signed_data != NULL && (signers = PKCS7_get0_signers(signed_data, NULL, 0)) != NULL
        && (digests = PKCS7_dataInit(signed_data, source)) != NULL) {
        PKCS7_SIGNER_INFO *info = sk_PKCS7_SIGNER_INFO_value(PKCS7_get_signer_info(signed_data), 0);

        while (BIO_read(digests, buffer, sizeof(buffer)) > 0)
            continue;
        if (PKCS7_signatureVerify(digests, signed_data, info, sk_X509_value(signers, 0)) == 1) {
            signer = sk_X509_value(signers, 0);
            X509_up_ref(signer);
            *embedded = X509_chain_up_ref(signed_data->d.sign->cert);
        }
    }
    if (digests != NULL)
        BIO_free_all(digests);
    else
        BIO_free(source);
    sk_X509_free(signers);
    PKCS7_free(signed_data);
    free(content);
    free(der);
    return signer;
}

/* Trust in `leaf`, once its signature holds. */
static void trust(char **field, X509 *leaf, STACK_OF(X509) *embedded) {
    int purpose = strcmp(field[12], "code") == 0 ? X509_PURPOSE_CODE_SIGN
        : strcmp(field[12], "time") == 0         ? X509_PURPOSE_TIMESTAMP_SIGN
                                                 : X509_PURPOSE_ANY;

    if (strcmp(field[10], "1") != 0)
        answer(field[0], "accept", "-");
    else if (!path_holds(leaf, embedded, field[6], field[7], atoll(field[8]), PATH))
        answer(field[0], "path", path_reason());
    else if (strcmp(field[11], "1") == 0
        && !path_holds(leaf, embedded, field[6], field[7], atoll(field[9]), REVOCATION))
        answer(field[0], "revocation", path_reason());
    else if (X509_check_purpose(leaf, purpose, 0) != 1)
        answer(field[0], "usage", "unsuitable certificate purpose");
    else
        answer(field[0], "accept", "-");
}

static void counter_part(char **field) {
    STACK_OF(X509) *embedded = NULL;
    X509 *leaf = countersigner(field, &embedded);

    if (leaf == NULL)
        answer(field[0], "signature", library_reason());
    else
        trust(field, leaf, embedded);
    ERR_clear_error();
    X509_free(leaf);
    OSSL_STACK_OF_X509_free(embedded);
}

static void cms_part(char **field) {
    long length, content_length;
    unsigned char *der = blob(field[2], &length);
    unsigned char *content = NULL;
    const unsigned char *at = der;
    CMS_ContentInfo *cms = d2i_CMS_ContentInfo(NULL, &at, length);
    STACK_OF(X509) *embedded = NULL;
    X509 *leaf = NULL;
    BIO *data = NULL;
    int signer = atoi(field[4]);

    if (cms == NULL) {
        answer(field[0], "signature", library_reason());
        goto end;
    }
    if (strcmp(field[3], "-") != 0) {
        content = blob(field[3], &content_length);
        data = BIO_new_mem_buf(content, (int)content_length);
    }
    if (CMS_verify(cms, NULL, NULL, data, NULL, CMS_BINARY | CMS_NO_SIGNER_CERT_VERIFY) != 1) {
        answer(field[0], "signature", library_reason());
        goto end;
    }
    CMS_SignerInfo_get0_algs(sk_CMS_SignerInfo_value(CMS_get0_SignerInfos(cms), signer), NULL, &leaf, NULL, NULL);
    embedded = CMS_get1_certs(cms);
    trust(field, leaf, embedded);
end:
    ERR_clear_error();
    BIO_free(data);
    OSSL_STACK_OF_X509_free(embedded);
    CMS_ContentInfo_free(cms);
    free(content);
    free(der);
}

/* The certificates of the signature the token stands in, which rssig offers
 * the token's path too. */
static STACK_OF(X509) *outer_certificates(const char *name) {
    long length;
    unsigned char *der = blob(name, &length);
    const unsigned char *at = der;
    CMS_ContentInfo *cms = d2i_CMS_ContentInfo(NULL, &at, length);
    STACK_OF(X509) *found = cms == NULL ? NULL : CMS_get1_certs(cms);

    CMS_ContentInfo_free(cms);
    free(der);
    ERR_clear_error();
    return found == NULL ? sk_X509_new_null() : found;
}

static int token_holds(char **field, long long at, enum mode asked) {
    long length, stamped_length;
    unsigned char *der = blob(field[2], &length);
    unsigned char *stamped = blob(field[3], &stamped_length);
    const unsigned char *cursor = der;
    PKCS7 *token;
    TS_VERIFY_CTX *context = TS_VERIFY_CTX_new();
    int ok = 0;

    /* The context owns what it is given. */
    TS_VERIFY_CTX_set_flags(context, TS_VFY_VERSION | TS_VFY_DATA | TS_VFY_SIGNER | TS_VFY_SIGNATURE);
    TS_VERIFY_CTX_set0_data(context, BIO_new_mem_buf(stamped, (int)stamped_length));
    TS_VERIFY_CTX_set0_store(context, store_for(field[6], field[7], at, asked));
    TS_VERIFY_CTX_set0_certs(context, outer_certificates(field[5]));
    /* Read last, since what comes before clears the library's errors. */
    token = d2i_PKCS7(NULL, &cursor, length);
    if (token != NULL)
        ok = TS_RESP_verify_token(context, token) == 1;
    TS_VERIFY_CTX_free(context);
    PKCS7_free(token);
    free(stamped);
    free(der);
    return ok;
}

static void token_part(char **field) {
    int trusted = strcmp(field[10], "1") == 0;

    if (!token_holds(field, atoll(field[8]), trusted ? PATH : NOTHING))
        answer(field[0], x509_error == X509_V_OK ? "signature" : "path", path_reason());
    else if (trusted && strcmp(field[11], "1") == 0 && !token_holds(field, atoll(field[9]), REVOCATION))
        answer(field[0], "revocation", path_reason());
    else
        answer(field[0], "accept", "-");
    ERR_clear_error();
}

int main(int argc, char **argv) {
    char path[4096], *line = NULL;
    size_t capacity = 0;
    FILE *jobs;

    if (argc != 2)
        die("usage: openssl-driver <directory>");
    if (CRYPTO_set_mem_functions(allocate, reallocate, release) != 1)
        die("libcrypto keeps its own allocator");
    directory = argv[1];
    snprintf(path, sizeof(path), "%s/jobs.tsv", directory);
    jobs = fopen(path, "r");
    if (jobs == NULL)
        die(path);
    while (getline(&line, &capacity, jobs) > 0) {
        char *field[COLUMNS], *rest = line;
        int count = 0;

        line[strcspn(line, "\n")] = 0;
        while (count < COLUMNS && (field[count] = strsep(&rest, "\t")) != NULL)
            count++;
        if (count != COLUMNS || rest != NULL)
            die("a job without its columns");
        if (strcmp(field[1], "token") == 0)
            token_part(field);
        else if (strcmp(field[1], "counter") == 0)
            counter_part(field);
        else
            cms_part(field);
        fflush(stdout);
    }
    free(line);
    fclose(jobs);
    return 0;
}
