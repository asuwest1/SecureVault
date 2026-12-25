#!/bin/sh
# Provisions a throwaway Samba AD domain with test users and groups, then runs it.
set -e
umask 077
mkdir -p /tls
cd /tls
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=SecureVault Test CA" -keyout ca.key -out ca.pem \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=dc1.vault.test" -keyout dc.key -out dc.csr 2>/dev/null
printf 'subjectAltName=DNS:localhost,DNS:dc1.vault.test,IP:127.0.0.1\n' > san
openssl x509 -req -in dc.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile san -out dc.pem 2>/dev/null

rm -f /etc/samba/smb.conf
samba-tool domain provision --quiet --server-role=dc --dns-backend=NONE --host-name=dc1 \
  --realm=VAULT.TEST --domain=VAULT --adminpass='Admin-Passw0rd!' \
  --option="acl_xattr:security_acl_name = user.NTACL" \
  --option="tls certfile = /tls/dc.pem" --option="tls keyfile = /tls/dc.key" --option="tls cafile = /tls/ca.pem"


samba-tool domain passwordsettings set --history-length=0 --min-pwd-age=0 --max-pwd-age=0 >/dev/null
for user in svc-vault alice bob carol dave; do
  samba-tool user create "$user" 'User-Passw0rd!' --mail-address="$user@vault.test" >/dev/null
done
samba-tool group add Vault-Admins >/dev/null
samba-tool group add Vault-Readers >/dev/null
samba-tool group add "IT (Ops)" >/dev/null
samba-tool group addmembers Vault-Admins alice >/dev/null
samba-tool group addmembers "IT (Ops)" bob >/dev/null
samba-tool group addmembers Vault-Readers "IT (Ops)" >/dev/null   # bob is a reader through nesting
samba-tool group addmembers Vault-Readers dave >/dev/null
samba-tool user disable dave
echo "directory ready"
mkdir -p /run/samba
exec samba --foreground --no-process-group --debug-stdout --model=single --option="server services = ldap"
