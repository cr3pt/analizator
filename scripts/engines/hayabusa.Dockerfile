# Build context: trusted Linux release unpacked with its config and rules.
FROM debian:trixie-slim
WORKDIR /opt/hayabusa
COPY --chmod=0555 hayabusa ./hayabusa
COPY config/ ./config/
COPY rules/ ./rules/
ENV PATH="/opt/hayabusa:${PATH}"
RUN chmod -R a+rX config rules && hayabusa --version && test -d rules/config && timeout --version
USER 65534:65534
