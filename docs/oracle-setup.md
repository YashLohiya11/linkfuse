# Setting up a free Oracle Cloud server for LinkFuse

This guide creates the relay server LinkFuse needs, using Oracle Cloud's
**Always Free** tier. You don't need any cloud experience. It takes about
15 minutes.

Oracle changes its website now and then, so a button may have a slightly
different name. Look for the closest match.

## Part 1: Create the server

1. Sign in at <https://cloud.oracle.com>.
2. Note your **home region** in the top-right corner (for example
   "India West (Mumbai)"). Always Free servers can only be created there.
3. Open the **☰ menu** (top-left) → **Compute** → **Instances**.
4. Click **Create instance**.
5. **Name:** `linkfuse-relay`.
6. **Image and shape** → click **Edit** (or **Change image**):
   - **Image:** choose **Canonical Ubuntu**, version **24.04**. The normal
     one, not "Minimal".
   - **Shape:** click **Change shape** → **Ampere** →
     **VM.Standard.A1.Flex**. Set **1 OCPU** and **6 GB memory**. It should
     show an **"Always Free-eligible"** label.
   - If creating it later fails with **"Out of capacity"**, come back here
     and pick **Specialty and previous generation** →
     **VM.Standard.E2.1.Micro** instead. That one is also free.
7. **Networking:** leave the defaults: **Create new virtual cloud network**
   and **Create new public subnet**. Make sure
   **Automatically assign public IPv4 address** is turned **on**.
8. **Add SSH keys:** choose **Generate a key pair for me**, then click
   **Save private key**. A file ending in `.key` downloads.
   - Move it to a safe folder, for example `C:\Users\<you>\.ssh\`.
   - **Never share this file or upload it anywhere, including GitHub.** It's
     the password to your server.
9. Leave **Boot volume** as it is and click **Create**.
10. Wait until the status turns green and says **Running** (1–3 minutes).
11. On the instance page, find **Public IP address** and copy it.

**If the instance shows no public IP** (the create wizard sometimes greys
out the public IP switch when it creates the network for you):
instance → **Networking** tab → click the VNIC under **Attached VNICs** →
**IP administration** → **⋯** on the primary IP → **Edit** →
**Public IP type: Ephemeral public IP** → **Update**. Ephemeral public IPs
are free.

## Part 2: Open the LinkFuse port

Oracle blocks all incoming traffic except SSH by default. LinkFuse uses
**UDP port 51820**.

1. On the instance page, under **Primary VNIC** (or the **Networking** tab),
   click the **Subnet** link.
2. Open **Security Lists** (or the **Security** tab) → click
   **Default Security List for …**.
3. Click **Add Ingress Rules** and fill in:
   - **Source Type:** CIDR
   - **Source CIDR:** `0.0.0.0/0`
   - **IP Protocol:** **UDP**
   - **Source Port Range:** leave empty
   - **Destination Port Range:** `51820`
   - **Description:** `LinkFuse`
4. Click **Add Ingress Rules**.

The server's own firewall is configured later by the LinkFuse install
script; you don't need to do anything for it now.

## Part 3: Check you can log in

Open PowerShell on your laptop and run (replace the path and IP):

```powershell
ssh -i "C:\Users\<you>\.ssh\ssh-key-XXXX.key" ubuntu@<PUBLIC_IP>
```

Type `yes` when it asks about the fingerprint. If you see a prompt like
`ubuntu@linkfuse-relay:~$`, it works. Type `exit` to leave.

If Windows complains that the key's permissions are too open, run this
once (replace the path), then try again:

```powershell
icacls "C:\Users\<you>\.ssh\ssh-key-XXXX.key" /inheritance:r /grant:r "$($env:USERNAME):R"
```
