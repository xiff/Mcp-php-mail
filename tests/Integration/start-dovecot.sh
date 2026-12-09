#!/usr/bin/env bash
# Starts a throwaway Dovecot (IMAP, 127.0.0.1:10143, no TLS) for integration tests.
# Needs root (or sudo) and the dovecot-imapd package. Prints the env line to export.
set -euo pipefail
DIR="${1:-$(mktemp -d /tmp/mailmcp-dovecot.XXXXXX)}"
mkdir -p "$DIR/run" "$DIR/home"
cat > "$DIR/users" <<USERS
test@example.org:{PLAIN}integration-secret
USERS
cat > "$DIR/dovecot.conf" <<CONF
base_dir = $DIR/run
log_path = $DIR/dovecot.log
protocols = imap
listen = 127.0.0.1
ssl = no
disable_plaintext_auth = no
auth_mechanisms = plain login
first_valid_uid = 1
passdb {
  driver = passwd-file
  args = scheme=PLAIN username_format=%u $DIR/users
}
userdb {
  driver = static
  args = uid=nobody gid=nogroup home=$DIR/home/%u
}
mail_location = maildir:~/Maildir
service imap-login {
  inet_listener imap {
    address = 127.0.0.1
    port = 10143
  }
  inet_listener imaps {
    port = 0
  }
}
namespace inbox {
  inbox = yes
  mailbox Drafts {
    auto = create
    special_use = \Drafts
  }
  mailbox Sent {
    auto = create
    special_use = \Sent
  }
  mailbox Trash {
    auto = create
    special_use = \Trash
  }
}
CONF
chown -R nobody:nogroup "$DIR/home"
chmod 755 "$DIR"
dovecot -c "$DIR/dovecot.conf"
for _ in $(seq 1 50); do
  (exec 3<>/dev/tcp/127.0.0.1/10143) 2>/dev/null && break
  sleep 0.1
done
echo "MAILMCP_IMAP_TEST=127.0.0.1:10143:test@example.org:integration-secret"
