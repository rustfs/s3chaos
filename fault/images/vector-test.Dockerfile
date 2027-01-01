# Build the worker with a named "catalog" context containing a Linux catalog-worker binary.
ARG PYTHON_IMAGE=python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
FROM ${PYTHON_IMAGE} AS kms
COPY fault/images/vector-kms.txt /app/requirements.txt
RUN python3 -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r /app/requirements.txt
COPY fault/vector_kms.py /app/vector_kms.py
USER 10001
ENTRYPOINT ["python3", "/app/vector_kms.py"]

FROM ${PYTHON_IMAGE} AS worker
COPY fault/images/vector-worker.txt /app/requirements.txt
RUN python3 -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r /app/requirements.txt && \
    install -d -m 0700 -o 10001 /run/vector-worker
COPY --from=catalog --chmod=0755 /catalog-worker /usr/local/bin/catalog-worker
ENV RUSTFS_CATALOG_WORKER_SOCKET=/run/vector-worker/control
USER 10001
ENTRYPOINT ["/usr/local/bin/catalog-worker", "--exact", "startup_entrypoint::tests::catalog_worker_native_lifecycle", "--nocapture"]
