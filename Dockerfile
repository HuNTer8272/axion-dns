# syntax=docker/dockerfile:1

# Build once on the runner's own architecture: the jar is the same everywhere.
FROM --platform=$BUILDPLATFORM eclipse-temurin:21-jdk AS build
WORKDIR /src
COPY .mvn/ .mvn/
COPY mvnw pom.xml ./
RUN --mount=type=cache,target=/root/.m2 ./mvnw -B -q dependency:go-offline -Dmaven.test.skip=true || true
COPY src/ src/
RUN --mount=type=cache,target=/root/.m2 ./mvnw -B -q package -Dmaven.test.skip=true

FROM eclipse-temurin:21-jre-alpine
LABEL org.opencontainers.image.title="AxionDNS" \
      org.opencontainers.image.description="A from-scratch DNS server in Java 21: recursive resolver with DNSSEC validation, authoritative zones, DoT and DoH" \
      org.opencontainers.image.source="https://github.com/HuNTer8272/axion-dns"
RUN addgroup -S axion && adduser -S -G axion -H -h /opt/axion axion
WORKDIR /opt/axion
COPY --from=build /src/target/axion.jar /opt/axion/axion.jar
COPY zones/ /etc/axion/zones/
USER axion
# 1053 rather than 53 so the server needs no privileges; publish it as 53 with -p 53:1053/udp.
EXPOSE 1053/udp 1053/tcp 8053/tcp
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD wget -qO- http://127.0.0.1:8053/healthz || exit 1
ENTRYPOINT ["java", "-XX:+UseSerialGC", "-XX:MaxRAMPercentage=75", "-jar", "/opt/axion/axion.jar"]
CMD ["serve", "--bind", "0.0.0.0", "--port", "1053", \
     "--http-bind", "0.0.0.0", "--http-port", "8053", \
     "--zone", "/etc/axion/zones/example.test.zone"]
