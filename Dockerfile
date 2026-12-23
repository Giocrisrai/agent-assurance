FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --system --no-create-home auditor
USER auditor
ENTRYPOINT ["agent-assurance"]
CMD ["demo"]
