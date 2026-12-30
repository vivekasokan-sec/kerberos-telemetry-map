FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin viveka
WORKDIR /src
COPY requirements.lock requirements.lock
RUN pip install --no-cache-dir --require-hashes --no-deps -r requirements.lock
COPY . .
RUN pip install --no-cache-dir --no-deps --no-build-isolation . \
 && chown -R viveka:viveka /src
USER viveka
ENTRYPOINT ["python", "-m", "kerberos_telemetry_map"]
