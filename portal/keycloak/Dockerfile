FROM quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165
# I4: build options are baked in here, so the server can run from a read-only file system
ENV KC_DB=postgres KC_CACHE=local KC_HTTP_RELATIVE_PATH=/auth KC_HTTPS_CLIENT_AUTH=required
RUN /opt/keycloak/bin/kc.sh build
