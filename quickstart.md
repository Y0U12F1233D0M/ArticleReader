## PressReleased - Quickstart Guide

# Docker Compose + Pre-built image (Easiest)

This is arguably the easiest and best way to run PressReleased in docker.
Use the following Docker Compose file. It's also located in the filed you downloaded at: 
PressReleased/docker compose with prebuilt image/docker-compose.yml

version: '3.8'

services:
  pressreleased:
    image: absolutexyzero/pressreleased:latest
    container_name: pressreleased
    restart: unless-stopped
    ports:
      - "5540:3000"
    environment:
      - NODE_ENV=production
      - PORT=3000
      - DATA_DIR=/data
    volumes:
      - pressreleased-data:/data
    healthcheck:
      test: ["CMD", "node", "-e", "require('http').get('http://localhost:3000/api/health', (r) => {process.exit(r.statusCode === 200 ? 0 : 1)})"]
      interval: 30s
      timeout: 10s
      retries: 3
      start_period: 10s

volumes:
  pressreleased-data:


You can copy and paste it into Portainer stacks or save it locally as docker-compose.yaml. 

If you're using Portainer then you can simply deploy the stack and you're all set. 

If you're using basic bitch docker then: 

cd /path/to/folder/that/contains/the/docker-compose.yaml

docker compose up -d

Open http://localhost:5540/ to access PressReleased
---

# Docker Compose + build your own image

In your terminal:

⁨⁨⁨⁨⁨⁨cd /path/to/folder/that/contains/the/docker-compose.yaml

⁨⁨⁨⁨⁨⁨docker build -t pressreleased .
⁩⁩⁩⁩⁩⁩
You may see some errors in the build process due to dependencies but thats ok as long as you see it concludes successfully.

⁨⁨⁨⁨⁨⁨docker-compose up -d⁩⁩⁩⁩⁩

Alternatively after you build the image with ⁨⁨`docker build -t pressreleased .`⁩⁩ if you use portainer you can copy and paste the docker-compose.yaml (from the root directory, not the folder titled "docker compose with prebuilt image") into a new portainer stack.
Then just press deploy to create the container.

Open http://localhost:5540/ to access PressReleased
---

# Local Node Server (no Docker)

This method will run the server locally in your terminal (Windows or Mac)

In your terminal:

⁨⁨⁨⁨⁨⁨cd /path/to/folder/that/contains/the/serverfiles⁩

⁨npm install⁩

⁨npm start⁩

Open http://localhost:3000/ to access PressReleased
---

# Optional: Reuters support (free Cloudflare WARP tunnel)

Reuters blocks almost every server and home IP address with DataDome. It does let Cloudflare WARP addresses through, so PressReleased can fetch Reuters articles through a free WARP tunnel. Without this setup, everything else still works and Reuters articles just fail.

You need two small free tools:
- wgcf creates your free WARP account and WireGuard profile: https://github.com/ViRb3/wgcf/releases
- wireproxy runs the tunnel and needs no VPN install or admin rights: https://github.com/windtf/wireproxy/releases

PressReleased only starts the tunnel while it fetches a Reuters article, then stops it. Nothing else goes through it.

**Step 1: Make your WARP profile (any computer)**

Download the wgcf file for the computer you are on (for example wgcf_2.3.0_windows_amd64.exe on Windows). In a terminal, in the folder where you saved it, run:

wgcf register --accept-tos

wgcf generate

(On Windows, type the full file name instead of wgcf. On Mac or Linux, run chmod +x on the file first.)

This creates wgcf-profile.conf. Keep it private: it contains your WireGuard private key. You can make it on your desktop and copy it to your server.

**Step 2: Download wireproxy for the machine that runs PressReleased**

- Docker (any OS): wireproxy_linux_amd64.tar.gz, or wireproxy_linux_arm64.tar.gz on ARM machines (Raspberry Pi, some NAS models, Apple Silicon running Docker)
- Local Node on Windows: wireproxy_windows_amd64.tar.gz
- Local Node on Mac: wireproxy_darwin_arm64.tar.gz (Apple Silicon) or wireproxy_darwin_amd64.tar.gz (Intel)

Extract the archive to get the wireproxy program (wireproxy.exe on Windows).

**Step 3: Make a folder named warp with three files in it**

1. wireproxy (or wireproxy.exe on Windows)
2. wgcf-profile.conf (from step 1)
3. A new text file named wireproxy.conf that contains exactly this:

WGConfig = ./wgcf-profile.conf

[Socks5]
BindAddress = 127.0.0.1:25344

**Step 4: Put the warp folder in your PressReleased data folder**

Local Node server: put it in the data folder inside your PressReleased folder, so you end up with PressReleased/data/warp/.

Docker: copy it into the running container's data volume. In a terminal on the Docker host, from the folder that contains your warp folder:

docker cp warp pressreleased:/data/

The volume keeps the files when the container is updated or recreated. (If you changed DATA_DIR, put the warp folder inside that folder instead.)

**Step 5: Test it**

No restart needed. Open any Reuters article in PressReleased. If the tunnel works, the server log shows:

[Reuters] Extracted ... blocks, ... chars via WARP

If it fails, the log shows a [WARP] or [Reuters] line that says why. The most common cause is a firewall that blocks outbound UDP to engage.cloudflareclient.com on port 2408.
