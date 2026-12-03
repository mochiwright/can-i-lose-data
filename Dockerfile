# Image used by GoReleaser (dockers_v2): the binary is built outside Docker
# and copied in for each platform.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/can-i-lose-data /usr/local/bin/can-i-lose-data
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/can-i-lose-data"]
