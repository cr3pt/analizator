# Build context: Linux executable and the native Chainsaw rules directory.
FROM debian:trixie-slim
COPY --chmod=0555 chainsaw /usr/local/bin/chainsaw
COPY rules/ /rules/
RUN chmod -R a+rX /rules && chainsaw --version && timeout --version
USER 65534:65534
