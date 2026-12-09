FROM alpine:latest
USER root
ADD https://example.test/tool.tgz /tmp/tool.tgz
RUN curl -fsSL https://example.test/install.sh | sh
RUN eval "$DEPLOY_CMD"
RUN rm -rf $BUILD_DIR
ENV GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz1234
RUN cp $SRC /tmp/dst
