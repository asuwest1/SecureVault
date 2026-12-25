# Throwaway Active Directory domain for LdapServiceTests. Never use outside tests:
# its passwords are public.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y samba samba-ad-dc winbind openssl
COPY start-dc.sh /start-dc.sh
CMD ["sh", "/start-dc.sh"]
