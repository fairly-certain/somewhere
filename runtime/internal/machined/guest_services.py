# Fixed declared-service policy shared by clone identity and builder sealing.
# Keep each unit in one role. Consumers derive their complete unit sets below.
FORGE_APPLICATION_UNITS = (
    'app-web-warm.service',
    'app-web.service',
    'app-api.service',
    'app-stack.service',
    'mailpit.service',
    'forge-mailpit.service',
)
FORGE_SSH_UNITS = ('ssh.socket', 'ssh.service')
FORGE_DATABASE_UNITS = ('postgresql.service',)
FORGE_CACHE_UNITS = ('memcached.service',)
FORGE_CONTAINER_UNITS = (
    'docker.socket', 'docker.service', 'containerd.service',
    'podman.socket', 'podman.service',
)
FORGE_SESSION_UNITS = ('user@1000.service', 'user-runtime-dir@1000.service')
FORGE_ENTROPY_UNITS = ('systemd-random-seed.service',)

FORGE_IDENTITY_UNITS = (
    FORGE_APPLICATION_UNITS + FORGE_SSH_UNITS + FORGE_DATABASE_UNITS
    + FORGE_CACHE_UNITS + FORGE_CONTAINER_UNITS
)
FORGE_SEAL_EARLY_UNITS = (
    FORGE_APPLICATION_UNITS + FORGE_SSH_UNITS + FORGE_DATABASE_UNITS
)
FORGE_SEAL_LATE_UNITS = (
    FORGE_CACHE_UNITS + FORGE_CONTAINER_UNITS + FORGE_SESSION_UNITS
    + FORGE_ENTROPY_UNITS
)
