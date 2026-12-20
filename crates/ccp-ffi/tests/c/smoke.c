/* Links against libccp_ffi.a through include/ccp.h: start an engine, read
 * its status and a missing stream's write code, free everything.
 * scripts/build-all.sh builds and runs it on the build machine. */
#include <stdio.h>
#include <string.h>

#include "ccp.h"

static int expect(const char *what, const char *json, const char *needle) {
    if (json == NULL || strstr(json, needle) == NULL) {
        fprintf(stderr, "smoke: %s: %s\n", what, json ? json : "(null)");
        return 1;
    }
    return 0;
}

int main(void) {
    int failed = 0;
    CcpEngine *engine = ccp_engine_new();
    if (engine == NULL) {
        fprintf(stderr, "smoke: no engine\n");
        return 1;
    }
    char *r = ccp_request(engine, "start", "{\"role\":\"client\",\"no_relays\":true}", NULL, 0);
    failed |= expect("start", r, "\"ok\":true");
    ccp_free_string(r);
    r = ccp_request(engine, "status", NULL, NULL, 0);
    failed |= expect("status", r, "\"role\":\"client\"");
    ccp_free_string(r);
    if (ccp_write(engine, 42, (const uint8_t *)"x", 1) != CCP_WRITE_NO_STREAM) {
        fprintf(stderr, "smoke: write to a missing stream\n");
        failed = 1;
    }
    uint8_t *blob = NULL;
    size_t len = 0;
    char *ev = ccp_next_event(engine, 10, &blob, &len);
    if (ev != NULL) ccp_free_string(ev);
    if (blob != NULL) ccp_free_bytes(blob, len);
    ccp_engine_free(engine);
    if (!failed) printf("smoke: ok (ccp %s)\n", ccp_version());
    return failed;
}
