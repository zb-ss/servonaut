"""Seed an isolated Hetzner project for disposable server journeys."""

from e2e.journeys.hetzner_images import STAGING, seed_projects

CLEANUP_KEY = 'test-deploy'


def seed_cleanup_projects(seed, providers):
    seed_projects(seed, providers)
    project = providers.hetzner_projects.get(STAGING)
    project.seed_ssh_key(
        CLEANUP_KEY, 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE2Edeploykeyonly00000000000000000 test',
    )
    return project
