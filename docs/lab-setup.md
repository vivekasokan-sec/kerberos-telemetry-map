# Lab setup

This is the rebuild of the three machines that ran on 15 December 2026. Operator prompt: `viveka@viveka-lab:~$`. Domain DNS `viveka.lab`, NetBIOS `VIVEKA`. The commands below are the ones that succeeded. The password passed to `--adminpass` is a local lab password. It is not recorded in this repository. Pick a new one and keep it out of the git history.

The domain controller container is privileged because Samba sets an NT ACL on sysvol during provision. Without that, provision stops with `NT_STATUS_ACCESS_DENIED`.

The image `USER` is `viveka` (uid 10001). Samba setup below uses `docker exec -u root` so it can write `/etc/samba` and listen on the directory ports. The 15 December run used an image whose default user was root; the command output in this note is from that run.

## 1. Build the image

```bash
sudo docker build -t viveka-lab-base lab
```

Expected: the last lines include `Successfully tagged viveka-lab-base:latest`.

The base tag pulled for that image was `debian:bookworm-slim`, digest `sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e`. Inside the container:

```text
Debian GNU/Linux 12 (bookworm)
12.15
Version 4.17.12-Debian
```

Docker on this host was 29.1.3.

## 2. Create the network

```bash
sudo docker network create viveka-lab
```

Expected: docker prints a network id.

## 3. Start the domain controller and provision it

```bash
sudo docker run -d --name viveka-dc --privileged --hostname VIVEKA-DC \
  --network viveka-lab --network-alias VIVEKA-DC.viveka.lab \
  viveka-lab-base sleep infinity
sudo docker exec -u root viveka-dc rm -f /etc/samba/smb.conf
sudo docker exec -u root -e LABPASS="$LABPASS" viveka-dc \
  samba-tool domain provision --use-rfc2307 --realm=VIVEKA.LAB --domain=VIVEKA \
  --server-role=dc --dns-backend=SAMBA_INTERNAL --adminpass="$LABPASS" \
  --host-name=VIVEKA-DC
```

Set `LABPASS` in the shell first. Expected tail:

```text
Server Role:           active directory domain controller
Hostname:              VIVEKA-DC
NetBIOS Domain:        VIVEKA
DNS Domain:            viveka.lab
```

The domain SID on this run was `S-1-5-21-4062065353-320311797-1614884496`. A new provision mints a new SID.

## 4. Start Samba and add the account

```bash
sudo docker exec -u root viveka-dc samba -D
sudo docker exec -u root -e LABPASS="$LABPASS" viveka-dc \
  samba-tool user create viveka.admin "$LABPASS" \
  --given-name=Vivek --surname=A --use-username-as-cn
sudo docker exec -u root viveka-dc samba-tool user list
```

Expected:

```text
User 'viveka.admin' added successfully
Administrator
viveka.admin
Guest
krbtgt
```

`ps` inside the container should show `samba: root process` and `/usr/sbin/winbindd`. A defunct `samba` process means winbind failed to start. The image installs the `winbind` package so `/usr/sbin/winbindd` exists.

## 5. Start the file server

```bash
sudo docker run -d --name viveka-fts --hostname VIVEKA-FTS \
  --network viveka-lab --network-alias VIVEKA-FTS.viveka.lab \
  viveka-lab-base sleep infinity
```

```bash
sudo docker exec -u root viveka-fts bash -c 'mkdir -p /srv/transfer && printf "%s\n" "viveka.lab transfer share. Operator Vivek A." > /srv/transfer/readme.txt && cat > /etc/samba/smb.conf << "EOF"
[global]
   workgroup = VIVEKA
   server role = standalone server
   netbios name = VIVEKA-FTS
   map to guest = Bad User
   server string = VIVEKA-FTS
[transfer]
   path = /srv/transfer
   read only = yes
   guest ok = yes
   browsable = yes
EOF
smbd -D
nmbd -D
testparm -s'
```

Expected: `Server role: ROLE_STANDALONE` and a `[transfer]` share with `guest ok = Yes`.

## 6. Start the client and read the share

```bash
sudo docker run -d --name viveka-cl1 --hostname VIVEKA-CL1 \
  --network viveka-lab --network-alias VIVEKA-CL1.viveka.lab \
  viveka-lab-base sleep infinity
sudo docker exec viveka-cl1 smbclient -L //viveka-fts -N
sudo docker exec viveka-cl1 smbclient //viveka-fts/transfer -N -c 'ls; get readme.txt /tmp/readme.txt'
sudo docker exec viveka-cl1 cat /tmp/readme.txt
sudo docker exec viveka-cl1 smbclient -L //viveka-dc -N
```

Expected from the file server: share `transfer`, then the file text `viveka.lab transfer share. Operator Vivek A.`

Expected from the domain controller:

```text
Anonymous login successful
sysvol
netlogon
```

## 7. If the client times out on port 445

On this host, `iptables-legacy` had `FORWARD` policy `DROP`. The host could open `172.18.0.3:445`, and the client container could not, until:

```bash
sudo iptables-legacy -I FORWARD 1 -s 172.18.0.0/16 -d 172.18.0.0/16 -j ACCEPT
```

Expected after that rule: a TCP connect to port 445 from `viveka-cl1` succeeds, and `smbclient` prints the share list. Check the addresses you actually got:

```bash
sudo docker inspect -f '{{.Name}} {{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' \
  viveka-dc viveka-fts viveka-cl1
```

Observed on this run:

```text
/viveka-dc 172.18.0.2
/viveka-fts 172.18.0.3
/viveka-cl1 172.18.0.4
```

A later rebuild can assign different addresses. Use the inspect output.

## What this lab is not

It does not produce events 4768, 4769, or 4771. Score those with the synthetic file and with `validate-public`, as [VALIDATION.md](../VALIDATION.md) records.
