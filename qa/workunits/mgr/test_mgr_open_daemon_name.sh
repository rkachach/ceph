#!/bin/bash
#
# Check that ceph-mgr handles an MMgrOpen whose daemon_name contains JSON
# special characters without side effects.
#
# fetch_missing_metadata() builds a "mds metadata" mon command from the
# daemon_name the client sent. The name must be encoded as a JSON string, so
# quotes or other special characters in it cannot change the command.
#
# This test creates a read-only client, has ceph_test_mgr_open_daemon_name send
# an MMgrOpen with such a daemon_name, and fails if the client's caps changed.

set -ex

CLIENT=client.mgr-open-daemon-name
KEYRING=$(mktemp)
trap 'ceph auth rm "$CLIENT" || true; rm -f "$KEYRING"' EXIT

# Read-only key on mon and mgr.
ceph auth get-or-create "$CLIENT" mon 'allow r' mgr 'allow r' -o "$KEYRING"

echo "client caps before:"
ceph auth get "$CLIENT"

# Send the MMgrOpen as the read-only client.
ceph_test_mgr_open_daemon_name -n "$CLIENT" --keyring "$KEYRING"

# Give the mgr/mon a moment to process any issued command.
sleep 5

echo "client caps after:"
CAPS=$(ceph auth get "$CLIENT")
echo "$CAPS"

# The client's caps must be unchanged.
if echo "$CAPS" | grep -q 'caps mon = "allow \*"' ||
   echo "$CAPS" | grep -q 'caps osd = "allow \*"' ||
   echo "$CAPS" | grep -q 'caps mds = "allow \*"'; then
    echo "FAIL: client caps changed after MMgrOpen"
    exit 1
fi

# The original read-only cap must still be present.
echo "$CAPS" | grep -q 'caps mon = "allow r"'

echo "PASS: client caps unchanged after MMgrOpen"
