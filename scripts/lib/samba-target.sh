#!/bin/sh
# Shared Samba-target recipe for the demos that need an SMB server to browse.
#
# Sourced by BOTH demos/smb-browser/smb-demo.sh and scripts/full-live-demo.sh so
# there is exactly one share layout, one credential convention and one smb.conf.
# Two copies of a lab fileserver would drift silently, and the SMB Browser's
# checks assert the CONTENTS of that share — a demo whose README.txt moved would
# then fail for a reason that has nothing to do with SMB.
#
# samba_target_files <outdir>   writes Dockerfile, smb.conf, entrypoint.sh
#
# The entrypoint reads SMB_USER / SMB_PASS from the environment; both demos pass
# throwaway lab credentials.

samba_target_files() {
    outdir="$1"
    [ -n "$outdir" ] || { echo "samba_target_files: need an output directory" >&2; return 1; }
    mkdir -p "$outdir"

    cat > "$outdir/Dockerfile" <<'DOCKERFILE'
FROM debian:stable-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends samba samba-common-bin smbclient \
    && rm -rf /var/lib/apt/lists/*
COPY smb.conf /etc/samba/smb.conf
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh
EXPOSE 445
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
DOCKERFILE

    cat > "$outdir/smb.conf" <<'CONF'
[global]
   workgroup = WORKGROUP
   server string = FileServer
   security = user
   map to guest = never
   server min protocol = SMB2
   server max protocol = SMB3
   smb ports = 445
   disable netbios = yes
   log level = 1
   load printers = no
   printing = bsd
   printcap name = /dev/null

[share]
   comment = Demo share
   path = /srv/share
   read only = no
   browseable = yes
   valid users = %U
CONF

    # The entrypoint creates the unix+samba user, seeds the share, then runs smbd
    # in the foreground. Credentials come in via env (throwaway lab creds).
    cat > "$outdir/entrypoint.sh" <<'ENTRY'
#!/bin/sh
set -e
: "${SMB_USER:=demo}"
: "${SMB_PASS:=Passw0rd!}"

id "$SMB_USER" >/dev/null 2>&1 || useradd -M -s /usr/sbin/nologin "$SMB_USER"
printf '%s\n%s\n' "$SMB_PASS" "$SMB_PASS" | smbpasswd -s -a "$SMB_USER"
smbpasswd -e "$SMB_USER" >/dev/null

# Seed a small, obviously-fake tree so browse / cat / get / put all have content.
mkdir -p /srv/share/reports /srv/share/loot
cat > /srv/share/README.txt <<'TXT'
Demo SMB share for the Raccoon's Den SMB Browser.
Everything in here is fictional lab data — safe to read, copy, delete.
TXT
cat > /srv/share/loot/passwords.txt <<'TXT'
# FAKE credentials for the demo (not real).
svc_backup : Summer2024!
AKIAJUSTADEMOKEYAAAAA : wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
TXT
cat > /srv/share/reports/q3-notes.md <<'TXT'
# Q3 notes (demo)
- Nothing sensitive here — this is seeded demo content.
TXT
head -c 262144 /dev/urandom > /srv/share/reports/blob.bin   # 256 KiB, for get/put byte-match
chown -R "$SMB_USER":"$SMB_USER" /srv/share

echo "[smbtarget] user=$SMB_USER share=share ready; smbd starting..."
exec smbd --foreground --no-process-group --debug-stdout
ENTRY
}
