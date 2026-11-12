FROM caddy:2.11.7-alpine@sha256:eb4d35b7452d1ab6171fbdbe8d9275b2301dad6dad92115d91e19fb9b24d510f

# The upstream binary carries cap_net_bind_service. This copy has no file
# capability, allowing cap_drop: ALL and an unprivileged user on high ports.
RUN cp /usr/bin/caddy /usr/local/bin/caddy-rootless && chmod 0755 /usr/local/bin/caddy-rootless

COPY deploy/Caddyfile.container /etc/caddy/Caddyfile
COPY index.html manifest.webmanifest sw.js legal.html LICENSE ATTRIBUTION.md NOTICE /srv/
COPY assets /srv/assets
COPY icons /srv/icons
COPY vendor /srv/vendor

USER 10002:10002
ENTRYPOINT ["/usr/local/bin/caddy-rootless"]
CMD ["run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
