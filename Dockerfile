FROM python:3.12-slim
RUN useradd -m app
WORKDIR /app
COPY mcpgw ./mcpgw
COPY examples ./examples
USER app
ENV HOST=0.0.0.0 PORT=8080
EXPOSE 8080
# Mount your config at /app/config.json. Put a TLS-terminating proxy in front when exposing this beyond localhost.
CMD ["python", "-m", "mcpgw", "serve", "/app/config.json"]
