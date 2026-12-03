#!/bin/sh
set -eu
install -d -o root -g root -m 0700 /root/.ssh /run/sshd /run/systemd/system
if ! grep -Eq '^[0-9a-fA-F]{32}$' /etc/machine-id 2>/dev/null; then
  tr -d '-' < /proc/sys/kernel/random/uuid > /etc/machine-id
fi
cp /run/test-authorized/authorized_keys /root/.ssh/authorized_keys
chown root:root /root/.ssh/authorized_keys
chmod 0600 /root/.ssh/authorized_keys
ssh-keygen -A
cat > /run/sshd_config <<'EOF'
Port 22
ListenAddress 0.0.0.0
HostKey /etc/ssh/ssh_host_ed25519_key
PidFile /run/sshd.pid
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes yes
AllowUsers root
EOF
exec /usr/sbin/sshd -D -e -f /run/sshd_config
