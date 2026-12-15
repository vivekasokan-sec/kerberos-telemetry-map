FROM python:3.12-slim@sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin viveka
WORKDIR /src
COPY requirements.lock requirements.lock
RUN pip install --no-cache-dir --require-hashes --no-deps -r requirements.lock
COPY . .
RUN pip install --no-cache-dir --no-deps --no-build-isolation . \
 && chown -R viveka:viveka /src
USER viveka
ENTRYPOINT ["python", "-m", "kerberos_telemetry_map"]
