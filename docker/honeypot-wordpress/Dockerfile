# syntax=docker/dockerfile:1
# WordPress Honeypot
FROM python:3.12-slim
ENV DEBIAN_FRONTEND=noninteractive
WORKDIR /app
# Pinned: an unpinned install let a --no-cache rebuild pull Starlette 1.x /
# uvicorn 0.51 / h11 0.16, which broke the app at runtime (h11 rejected the
# uvicorn --header "server: Apache" value and the 1.x ASGI internals differ
# from what this app targets). Keep the tested pre-1.x Starlette stack.
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install \
      "fastapi==0.115.6" \
      "starlette==0.41.3" \
      "uvicorn==0.32.1" \
      "h11==0.14.0" \
      "jinja2==3.1.4" \
      "loguru==0.7.2" \
      "python-multipart==0.0.18"
COPY honeypot/ ./honeypot/
COPY app.py .
# The blog corpus: posts, pages, media metadata and the taxonomies derived from
# them. app.py imports it at module scope, so a missing copy is a startup crash.
COPY blog_content.py .
COPY templates/ ./templates/
# static/ now carries the uploads tree (17 attachments, 4 sizes each) that the
# posts reference.
COPY static/ ./static/
RUN mkdir -p /var/log/honeypot
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD python -c import urllib.request; urllib.request.urlopen(chr(39)+chr(39).join([chr(104),chr(116),chr(116),chr(112),chr(58),chr(47),chr(47),chr(108),chr(111),chr(99),chr(97),chr(108),chr(104),chr(111),chr(115),chr(116),chr(58),chr(56),chr(48),chr(56),chr(48),chr(47),chr(119),chr(112),chr(45),chr(108),chr(111),chr(103),chr(105),chr(110),chr(46),chr(112),chr(104),chr(112)])) || exit 1
# The Server: Apache banner is set by the realistic_headers middleware, so no
# uvicorn --header is needed (its value carried a leading space that newer
# uvicorn stopped stripping, which h11 then rejected). --no-server-header keeps
# uvicorn from leaking its own "server: uvicorn" banner.
CMD uvicorn app:app --host 0.0.0.0 --port 8080 --access-log --proxy-headers --no-server-header
