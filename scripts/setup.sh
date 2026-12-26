#!/usr/bin/env bash
# Creates .env with random values. Leaves an existing file alone.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -f .env ]; then
    echo ".env already exists, leaving it as it is"
    exit 0
fi

random() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }

umask 077
sed -e "s/^JWT_SECRET=.*/JWT_SECRET=$(random 32)/" \
    -e "s/^AUTH_USERS=.*/AUTH_USERS=analyst:$(random 8):ROLE_USER,manager:$(random 8):ROLE_ADMIN/" \
    .env.example > .env
echo "Created .env with random secrets and two made-up accounts (analyst, manager)"
