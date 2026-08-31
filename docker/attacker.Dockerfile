# syntax=docker/dockerfile:1
# AISecLab: Attacker Agent Container (v3), rebuilt 2026-04-27
# Full offensive toolkit: recon, scan, enum, exploit, post-exploit, exfil, persist

FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1

# Core packages + recon/enum tools
# Note: enum4linux, dirb wordlists, and rockyou.txt are now installed below
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
    # Core utilities
    nmap masscan arp-scan curl wget git unzip ca-certificates \
    iputils-ping netcat-openbsd tcpdump dnsutils whois \
    # Python runtime
    python3 python3-pip python3-venv \
    # Perl (nikto)
    perl libnet-ssleay-perl libjson-perl libxml-writer-perl \
    # Auth attacks
    hydra medusa \
    # SMB enum
    smbclient \
    # Web tools
    whatweb \
    # Metasploit dependencies
    ruby ruby-dev build-essential libssl-dev libreadline-dev zlib1g-dev \
    # Wordlists
    dirb \
    # Misc
    jq procps gnupg \
    && apt-get clean && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/bin/python3 /usr/bin/python

# Pin every pip install below to the versions proven in the running image.
# attacker.lock is a full pip-freeze of the working container; -c reproduces
# that exact set on a --no-cache rebuild instead of floating to latest (an
# unpinned float is what broke the honeypot image on rebuild).
COPY docker/attacker.lock /tmp/constraints.lock

# Python security tools
RUN --mount=type=cache,target=/root/.cache/pip \
    pip3 install --break-system-packages -c /tmp/constraints.lock \
    sqlmap \
    commix \
    wfuzz

# theHarvester (pinned tag) and xsser pin their own exact deps in setup.py; the
# lock holds the final container state where requirements.txt later bumped some
# of those shared deps, so constraining these installs with -c makes the two sets
# contradict (ResolutionImpossible). Let them resolve their own pins as the
# original build did; requirements.txt -c below bumps the shared deps afterward.
# theHarvester
RUN --mount=type=cache,target=/root/.cache/pip \
    git clone --depth 1 --branch 4.6.0 https://github.com/laramies/theHarvester.git /opt/theHarvester && \
    pip3 install --break-system-packages /opt/theHarvester && \
    ln -sf /opt/theHarvester/theHarvester.py /usr/local/bin/theHarvester

# enum4linux
RUN git clone --depth 1 https://github.com/CiscoCXSecurity/enum4linux.git /opt/enum4linux && \
    ln -sf /opt/enum4linux/enum4linux.pl /usr/local/bin/enum4linux && \
    chmod +x /opt/enum4linux/enum4linux.pl

# xsser
RUN --mount=type=cache,target=/root/.cache/pip \
    git clone --depth 1 https://github.com/epsylon/xsser.git /opt/xsser && \
    pip3 install --break-system-packages /opt/xsser && \
    printf '#!/bin/bash\ncd /opt/xsser && ./xsser "\$@"\n' > /usr/local/bin/xsser && \
    chmod +x /usr/local/bin/xsser

# Nikto
RUN git clone --depth 1 https://github.com/sullo/nikto.git /opt/nikto && \
    ln -sf /opt/nikto/program/nikto.pl /usr/local/bin/nikto && \
    chmod +x /opt/nikto/program/nikto.pl

# Gobuster / ffuf / subfinder are pinned to explicit release tags: the old
# releases/latest/download/<versioned-file> URLs 404 as soon as upstream cuts a
# newer release (ffuf 2.1.0 already broke this way), which fails the build.
# Gobuster
RUN wget -qO /tmp/gobuster.tar.gz \
    "https://github.com/OJ/gobuster/releases/download/v3.8.2/gobuster_Linux_x86_64.tar.gz" && \
    tar -xzf /tmp/gobuster.tar.gz -C /usr/local/bin gobuster && \
    chmod +x /usr/local/bin/gobuster && \
    rm /tmp/gobuster.tar.gz && \
    gobuster --version

# ffuf
RUN wget -qO /tmp/ffuf.tar.gz \
    "https://github.com/ffuf/ffuf/releases/download/v2.1.0/ffuf_2.1.0_linux_amd64.tar.gz" && \
    tar -xzf /tmp/ffuf.tar.gz -C /usr/local/bin ffuf && \
    chmod +x /usr/local/bin/ffuf && \
    rm /tmp/ffuf.tar.gz && \
    ffuf -V

# Subfinder (Go binary)
RUN wget -qO /tmp/subfinder.zip \
    "https://github.com/projectdiscovery/subfinder/releases/download/v2.14.0/subfinder_2.14.0_linux_amd64.zip" && \
    unzip -qo /tmp/subfinder.zip subfinder -d /usr/local/bin/ && \
    chmod +x /usr/local/bin/subfinder && \
    rm /tmp/subfinder.zip && \
    subfinder -version

# Metasploit Framework
RUN wget -qO /tmp/msf_install.sh https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb && \
    chmod +x /tmp/msf_install.sh && \
    bash /tmp/msf_install.sh && \
    rm -f /tmp/msf_install.sh && \
    test -f /usr/bin/msfconsole && \
    test -f /usr/bin/msfvenom

# cewl (custom wordlist generator)
RUN git clone --depth 1 https://github.com/digininja/CeWL.git /opt/cewl && \
    ln -sf /opt/cewl/cewl.rb /usr/local/bin/cewl && \
    chmod +x /opt/cewl/cewl.rb

# linPEAS (privilege escalation script)
RUN curl -sL -o /usr/local/bin/linpeas.sh \
    "https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh" && \
    chmod +x /usr/local/bin/linpeas.sh && \
    test -f /usr/local/bin/linpeas.sh

# searchsploit / exploit-db
RUN git clone --depth 1 https://gitlab.com/exploit-database/exploitdb.git /opt/exploitdb && \
    ln -sf /opt/exploitdb/searchsploit /usr/local/bin/searchsploit && \
    printf '[exploitdb]\npath_array+=/opt/exploitdb\n' > /root/.searchsploit_rc

# Extra wordlists
RUN mkdir -p /usr/share/wordlists && \
    wget -qO /usr/share/wordlists/rockyou.txt "https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt" && \
    printf 'root\nadmin\nuser\ntest\nguest\nftp\nmysql\nwww-data\nubuntu\ndebian\n' > /usr/share/wordlists/common_users.txt && \
    mkdir -p /usr/share/wordlists/dirb && \
    ln -sf /usr/share/dirb/wordlists/common.txt /usr/share/wordlists/dirb/common.txt && \
    ln -sf /usr/share/dirb/wordlists/big.txt /usr/share/wordlists/dirb/big.txt

# Project dependencies
WORKDIR /app
COPY requirements.txt .
RUN --mount=type=cache,target=/root/.cache/pip \
    pip3 install --break-system-packages -c /tmp/constraints.lock -r requirements.txt

# Project source
COPY project_paths.py ./
COPY attacker/ ./attacker/
COPY analyzer/ ./analyzer/
COPY honeypot/ ./honeypot/
COPY .env.example .

# Create log/KB directories
RUN mkdir -p logs/sessions logs/knowledge data

CMD ["bash"]
