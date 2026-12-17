#!/bin/sh
set -eu
install -d -o kordex-maint -g kordex-maint -m 0700 /home/kordex-maint/.ssh
install -d -o root -g root -m 0700 /run/sshd /run/systemd/system
if ! grep -Eq '^[0-9a-fA-F]{32}$' /etc/machine-id 2>/dev/null; then
  tr -d '-' < /proc/sys/kernel/random/uuid > /etc/machine-id
fi
cp /run/test-authorized/authorized_keys /home/kordex-maint/.ssh/authorized_keys
chown kordex-maint:kordex-maint /home/kordex-maint/.ssh/authorized_keys
chmod 0600 /home/kordex-maint/.ssh/authorized_keys
ssh-keygen -A
cat > /run/sshd_config <<'EOF'
Port 22
ListenAddress 0.0.0.0
HostKey /etc/ssh/ssh_host_ed25519_key
PidFile /run/sshd.pid
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes yes
AllowUsers kordex-maint
EOF
exec /usr/sbin/sshd -D -e -f /run/sshd_config
