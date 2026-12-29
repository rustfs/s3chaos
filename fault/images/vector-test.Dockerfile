# Build the worker with a named "catalog" context containing a Linux catalog-worker binary.
ARG PYTHON_IMAGE=python:3.12-slim-bookworm
FROM ${PYTHON_IMAGE} AS kms
RUN python3 -m pip install --no-cache-dir moto==5.1.18 Flask==3.1.2 flask-cors==6.0.1
COPY fault/vector_kms.py /app/vector_kms.py
USER 10001
ENTRYPOINT ["python3", "/app/vector_kms.py"]

FROM ${PYTHON_IMAGE} AS worker
RUN python3 -m pip install --no-cache-dir msgpack==1.1.2 && \
    install -d -m 0700 -o 10001 /run/vector-worker
COPY --from=catalog --chmod=0755 /catalog-worker /usr/local/bin/catalog-worker
ENV RUSTFS_CATALOG_WORKER_SOCKET=/run/vector-worker/control
USER 10001
ENTRYPOINT ["/usr/local/bin/catalog-worker", "--exact", "startup_entrypoint::tests::catalog_worker_native_lifecycle", "--nocapture"]
