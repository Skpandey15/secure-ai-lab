FROM eclipse-temurin:25-jre@sha256:daac5882d913911e9e6a8636545b89fa774963a97a2f18f57825d288246ff15a
RUN useradd --system --uid 10001 portal
COPY build/libs/api.jar /app/api.jar
COPY start.sh /app/start.sh
USER portal
ENTRYPOINT ["/app/start.sh"]
