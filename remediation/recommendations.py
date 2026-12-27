"""
Remediation recommendations module for the Container Security Assessment Platform.
Maps rule IDs to detailed remediation guidance for Docker and Kubernetes findings.
"""

from typing import Optional

REMEDIATION_DB: dict[str, dict] = {
    # =========================================================================
    # DOCKER RULES
    # =========================================================================
    "D001": {
        "title": "Remove Privileged Container Mode",
        "description": (
            "Running a container with --privileged grants it nearly all Linux kernel capabilities "
            "and disables seccomp, AppArmor, and SELinux protections. The container can access all "
            "devices on the host and can modify kernel parameters, making it essentially equivalent "
            "to running directly on the host. This breaks the core security isolation that containers provide."
        ),
        "impact_description": (
            "An attacker who compromises a privileged container can trivially escape to the host, "
            "read and modify any file on the host filesystem, load kernel modules, access raw network "
            "interfaces, manipulate other containers, and pivot to the entire infrastructure. "
            "Privileged container escapes are well-documented and have public exploit code."
        ),
        "recommendation": (
            "1. Remove the --privileged flag from your docker run command or Compose file.\n"
            "2. Identify what capabilities the application actually needs (e.g., NET_ADMIN, SYS_PTRACE).\n"
            "3. Use --cap-drop=ALL to drop all capabilities by default.\n"
            "4. Add back only the specific capabilities required with --cap-add=<CAPABILITY>.\n"
            "5. For device access, use --device=/dev/xxx instead of full privileged mode.\n"
            "6. Enable seccomp and AppArmor profiles explicitly if needed.\n"
            "7. Test the application in unprivileged mode and address any permission errors."
        ),
        "secure_config_example": (
            "# Secure: drop all, add only needed capabilities\n"
            "docker run \\\n"
            "  --cap-drop=ALL \\\n"
            "  --cap-add=NET_BIND_SERVICE \\\n"
            "  --security-opt=no-new-privileges:true \\\n"
            "  --security-opt=seccomp=/path/to/seccomp-profile.json \\\n"
            "  my-image:1.2.3@sha256:abc123..."
        ),
        "references": [
            "https://docs.docker.com/engine/reference/run/#runtime-privilege-and-linux-capabilities",
            "https://www.cisecurity.org/benchmark/docker",
            "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html",
            "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf",
        ],
        "priority": "CRITICAL",
    },

    "D002": {
        "title": "Run Container as Non-Root User",
        "description": (
            "By default, Docker containers run as root (UID 0) unless a USER directive is set in the "
            "Dockerfile or --user is passed at runtime. Running as root inside a container means that "
            "if an attacker exploits a vulnerability in the application, they immediately have root-level "
            "access inside the container. Combined with other misconfigurations this significantly eases "
            "container escape."
        ),
        "impact_description": (
            "An attacker with root access inside the container can read sensitive files, modify "
            "configuration, install tools, and exploit kernel vulnerabilities or misconfigurations "
            "(such as exposed sockets or host mounts) to escape to the host system with elevated privileges."
        ),
        "recommendation": (
            "1. Add a USER directive in your Dockerfile after installing packages:\n"
            "   RUN groupadd -r appgroup && useradd -r -g appgroup appuser\n"
            "   USER appuser\n"
            "2. Alternatively, pass --user=1001:1001 at runtime.\n"
            "3. Ensure the application's files and directories have correct ownership.\n"
            "4. Use --security-opt=no-new-privileges:true to prevent privilege escalation.\n"
            "5. Add readOnlyRootFilesystem where possible and mount writable tmpfs only where needed."
        ),
        "secure_config_example": (
            "# In Dockerfile:\n"
            "FROM python:3.12-slim\n"
            "RUN groupadd -r app && useradd -r -g app app\n"
            "WORKDIR /app\n"
            "COPY --chown=app:app . .\n"
            "USER app\n\n"
            "# At runtime:\n"
            "docker run --user=1001:1001 --security-opt=no-new-privileges:true my-image:1.2.3"
        ),
        "references": [
            "https://docs.docker.com/engine/reference/builder/#user",
            "https://www.cisecurity.org/benchmark/docker",
            "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html",
            "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf",
        ],
        "priority": "HIGH",
    },

    "D003": {
        "title": "Remove Docker Socket Mount",
        "description": (
            "Mounting /var/run/docker.sock inside a container gives the container full control over the "
            "Docker daemon on the host. Any process inside that container can create new containers, "
            "mount host filesystems, pull images, and execute arbitrary commands on the host — all without "
            "any additional privilege escalation needed. This is effectively giving the container root on "
            "the host."
        ),
        "impact_description": (
            "An attacker who gains code execution inside a container with the Docker socket mounted can "
            "immediately spawn a new privileged container that mounts the host root filesystem, read any "
            "secret or credential on the host, install backdoors, pivot to other containers, and compromise "
            "the entire host and potentially the cluster."
        ),
        "recommendation": (
            "1. Remove -v /var/run/docker.sock:/var/run/docker.sock from docker run or Compose.\n"
            "2. If the container must manage Docker (e.g., CI/CD), consider alternatives:\n"
            "   a. Use Kaniko or Buildah for image builds without the Docker daemon.\n"
            "   b. Expose a restricted TCP proxy (e.g., Tecnativa/docker-socket-proxy) that limits "
            "      which Docker API endpoints are accessible.\n"
            "3. If a TCP socket must be used, enforce mutual TLS (mTLS) authentication.\n"
            "4. Audit all containers for this mount regularly."
        ),
        "secure_config_example": (
            "# Using docker-socket-proxy to restrict access\n"
            "version: '3.8'\n"
            "services:\n"
            "  socket-proxy:\n"
            "    image: tecnativa/docker-socket-proxy\n"
            "    volumes:\n"
            "      - /var/run/docker.sock:/var/run/docker.sock:ro\n"
            "    environment:\n"
            "      CONTAINERS: 1   # only allow listing containers\n"
            "      POST: 0         # block all write operations\n"
            "\n"
            "  myapp:\n"
            "    image: my-image:1.2.3\n"
            "    environment:\n"
            "      DOCKER_HOST: tcp://socket-proxy:2375\n"
            "    # No direct socket mount"
        ),
        "references": [
            "https://docs.docker.com/engine/security/",
            "https://github.com/Tecnativa/docker-socket-proxy",
            "https://www.cisecurity.org/benchmark/docker",
            "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html",
        ],
        "priority": "CRITICAL",
    },

    "D004": {
        "title": "Drop Excessive Linux Capabilities",
        "description": (
            "Docker containers start with a default set of Linux capabilities that is broader than most "
            "applications need. These include capabilities like NET_RAW (raw packet crafting), SYS_CHOWN, "
            "SETUID, and others that can be abused. Granting capabilities beyond what the application "
            "requires increases the attack surface if the container is compromised."
        ),
        "impact_description": (
            "Excessive capabilities allow an attacker with container access to perform network attacks "
            "(ARP spoofing, packet sniffing with NET_RAW), manipulate filesystem permissions, "
            "impersonate other users (SETUID/SETGID), or in some cases load kernel modules and escape "
            "the container."
        ),
        "recommendation": (
            "1. Add --cap-drop=ALL to your docker run command to drop all capabilities.\n"
            "2. Identify the minimum capabilities your app needs by checking documentation or "
            "   running strace.\n"
            "3. Add back only required capabilities with --cap-add=<NAME>.\n"
            "4. Common safe sets: web servers need NET_BIND_SERVICE (or run on port >1024); "
            "   most apps need none.\n"
            "5. Enable seccomp profile to further restrict syscalls.\n"
            "6. Set --security-opt=no-new-privileges:true."
        ),
        "secure_config_example": (
            "docker run \\\n"
            "  --cap-drop=ALL \\\n"
            "  --cap-add=NET_BIND_SERVICE \\\n"
            "  --security-opt=no-new-privileges:true \\\n"
            "  --security-opt=seccomp=/etc/docker/seccomp-default.json \\\n"
            "  --read-only \\\n"
            "  my-image:1.2.3"
        ),
        "references": [
            "https://docs.docker.com/engine/reference/run/#runtime-privilege-and-linux-capabilities",
            "https://man7.org/linux/man-pages/man7/capabilities.7.html",
            "https://www.cisecurity.org/benchmark/docker",
            "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf",
        ],
        "priority": "HIGH",
    },

    "D005": {
        "title": "Disable Host Network Mode",
        "description": (
            "Using --network=host makes the container share the host's network namespace, bypassing "
            "Docker's network isolation entirely. The container can see and interact with all network "
            "interfaces, listen on any port, and sniff traffic on the host's network — just as if it "
            "were a process running directly on the host."
        ),
        "impact_description": (
            "An attacker with host network access can listen on privileged ports, intercept traffic "
            "from other containers and host services, perform network-level attacks against the host "
            "and adjacent systems, and bypass network-based access controls and firewalls that "
            "assume container network isolation."
        ),
        "recommendation": (
            "1. Remove --network=host from your docker run command.\n"
            "2. Use the default bridge network or create a custom overlay/bridge network.\n"
            "3. Publish only the specific ports needed with -p <host_port>:<container_port>.\n"
            "4. For multi-container communication, use Docker networks and service names.\n"
            "5. For performance-critical workloads, evaluate macvlan networks as an alternative."
        ),
        "secure_config_example": (
            "# Create an isolated network\n"
            "docker network create --driver bridge secure-net\n\n"
            "# Run container with specific port mapping only\n"
            "docker run \\\n"
            "  --network=secure-net \\\n"
            "  -p 8080:8080 \\\n"
            "  my-image:1.2.3"
        ),
        "references": [
            "https://docs.docker.com/network/host/",
            "https://docs.docker.com/network/bridge/",
            "https://www.cisecurity.org/benchmark/docker",
            "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html",
        ],
        "priority": "HIGH",
    },

    "D006": {
        "title": "Avoid Sensitive Host Path Mounts",
        "description": (
            "Bind-mounting sensitive host directories such as /etc, /proc, /sys, /root, /var, or / "
            "into a container exposes critical host system files and configuration to the container. "
            "These directories contain credentials, SSH keys, cron jobs, system configuration, kernel "
            "interfaces, and other sensitive resources."
        ),
        "impact_description": (
            "An attacker with access to a container that mounts /etc can read /etc/shadow for offline "
            "password cracking, modify /etc/cron.d to run arbitrary host commands, inject into "
            "/etc/ld.so.preload to hijack host processes. Mounting /proc gives access to process "
            "information and kernel interfaces for container escape attacks."
        ),
        "recommendation": (
            "1. Remove bind mounts of /etc, /proc, /sys, /root, /home, /var, and / from your containers.\n"
            "2. Use Docker named volumes for persistent data: -v myvolume:/app/data.\n"
            "3. If specific configuration files are needed, copy them into the image at build time.\n"
            "4. If a bind mount is unavoidable, mount the minimum path with read-only access: "
            "   -v /path/to/specific/file:/container/path:ro.\n"
            "5. Regularly audit volume mounts in production."
        ),
        "secure_config_example": (
            "# Use named volumes instead of host paths\n"
            "docker volume create app-data\n\n"
            "docker run \\\n"
            "  -v app-data:/app/data \\\n"
            "  --read-only \\\n"
            "  --tmpfs /tmp \\\n"
            "  my-image:1.2.3\n\n"
            "# If a config file is needed, embed at build time:\n"
            "# COPY config.yml /app/config.yml"
        ),
        "references": [
            "https://docs.docker.com/storage/volumes/",
            "https://www.cisecurity.org/benchmark/docker",
            "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf",
            "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html",
        ],
        "priority": "HIGH",
    },

    "D007": {
        "title": "Remove Unnecessary Exposed Ports",
        "description": (
            "Exposing ports that the application does not need, especially privileged ports (< 1024) "
            "or well-known service ports (22/SSH, 3306/MySQL, 6379/Redis) on external interfaces, "
            "increases the attack surface unnecessarily. Each exposed port is an entry point for "
            "attackers scanning the network."
        ),
        "impact_description": (
            "Unnecessary exposed ports allow attackers to directly connect to internal services "
            "that are not meant to be internet-accessible, brute-force credentials, exploit service "
            "vulnerabilities remotely, or use exposed debug/admin ports for unauthorized access to "
            "sensitive application internals."
        ),
        "recommendation": (
            "1. Audit which ports your application actually needs externally.\n"
            "2. Remove all -p / EXPOSE declarations for ports not needed from outside.\n"
            "3. For inter-container communication, use Docker networks instead of published ports.\n"
            "4. Bind published ports to specific interfaces: -p 127.0.0.1:8080:8080 for local only.\n"
            "5. Use a reverse proxy (nginx, Traefik) to front all HTTP/HTTPS traffic.\n"
            "6. Implement firewall rules at the host level as a secondary control."
        ),
        "secure_config_example": (
            "# Only expose the port the app serves on, bound to specific interface\n"
            "docker run \\\n"
            "  -p 127.0.0.1:8080:8080 \\\n"
            "  my-image:1.2.3\n\n"
            "# For internal-only service (no external access needed):\n"
            "docker run \\\n"
            "  --network=internal-net \\\n"
            "  my-image:1.2.3  # no -p flag at all"
        ),
        "references": [
            "https://docs.docker.com/engine/reference/builder/#expose",
            "https://docs.docker.com/network/",
            "https://www.cisecurity.org/benchmark/docker",
        ],
        "priority": "MEDIUM",
    },

    "D008": {
        "title": "Set Container Resource Limits",
        "description": (
            "Without resource limits, a single container can consume all available CPU and memory on "
            "the host, causing denial of service for other containers and system processes. This is "
            "both a reliability concern and a security concern, as an attacker who can influence the "
            "workload of a container can mount a resource exhaustion attack."
        ),
        "impact_description": (
            "Without limits, a compromised or buggy container can consume all host memory (causing OOM "
            "kills of critical processes), starve CPU from other workloads, fill disk, and effectively "
            "cause a denial-of-service on the host. Attackers can deliberately trigger resource "
            "exhaustion to disrupt other services."
        ),
        "recommendation": (
            "1. Set a memory limit: --memory=512m (adjust to application needs).\n"
            "2. Set a memory-swap limit: --memory-swap=512m (equal to --memory to disable swap).\n"
            "3. Set a CPU limit: --cpus=1.0 or --cpu-quota.\n"
            "4. Set --memory-reservation for soft limits.\n"
            "5. Monitor container resource usage with docker stats and set appropriate limits.\n"
            "6. In Docker Compose, use the deploy.resources section.\n"
            "7. Consider setting PID limits with --pids-limit to prevent fork bombs."
        ),
        "secure_config_example": (
            "docker run \\\n"
            "  --memory=512m \\\n"
            "  --memory-swap=512m \\\n"
            "  --memory-reservation=256m \\\n"
            "  --cpus=1.0 \\\n"
            "  --pids-limit=100 \\\n"
            "  my-image:1.2.3\n\n"
            "# Docker Compose:\n"
            "services:\n"
            "  myapp:\n"
            "    image: my-image:1.2.3\n"
            "    deploy:\n"
            "      resources:\n"
            "        limits:\n"
            "          cpus: '1.0'\n"
            "          memory: 512M\n"
            "        reservations:\n"
            "          memory: 256M"
        ),
        "references": [
            "https://docs.docker.com/config/containers/resource_constraints/",
            "https://www.cisecurity.org/benchmark/docker",
            "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf",
        ],
        "priority": "MEDIUM",
    },

    "D009": {
        "title": "Pin Image References with Digest",
        "description": (
            "Using mutable image tags like :latest or even :v1.2 means that the image pulled can "
            "change over time without the manifest reference changing. If a registry is compromised "
            "or a tag is overwritten with a malicious image, containers will pull and run the "
            "malicious image with no indication that anything has changed."
        ),
        "impact_description": (
            "An attacker who can modify a tag in a registry (through registry compromise, supply chain "
            "attack, or account takeover) can deliver malicious code to production systems. Using "
            ":latest also means accidental upgrades during CI/CD can introduce breaking changes or "
            "vulnerabilities."
        ),
        "recommendation": (
            "1. Replace :latest and mutable tags with immutable digest references.\n"
            "2. Get the digest: docker inspect --format='{{index .RepoDigests 0}}' image:tag\n"
            "3. Use the format: image@sha256:<hash> in all docker run commands and Dockerfiles.\n"
            "4. Integrate image signing with Docker Content Trust (DCT) or Notary.\n"
            "5. Use a tool like Snyk, Trivy, or Grype to scan images in CI before deployment.\n"
            "6. Set DOCKER_CONTENT_TRUST=1 in your environment to enforce signed images."
        ),
        "secure_config_example": (
            "# Get the digest\n"
            "docker pull nginx:1.25.3\n"
            "docker inspect --format='{{index .RepoDigests 0}}' nginx:1.25.3\n"
            "# Output: nginx@sha256:a5a...b2c\n\n"
            "# Use digest in deployment\n"
            "docker run \\\n"
            "  nginx@sha256:a5a...b2c\n\n"
            "# In Dockerfile:\n"
            "FROM nginx@sha256:a5a...b2c"
        ),
        "references": [
            "https://docs.docker.com/engine/security/trust/",
            "https://docs.docker.com/reference/cli/docker/image/pull/#pull-an-image-by-digest-immutable-identifier",
            "https://www.cisecurity.org/benchmark/docker",
            "https://slsa.dev/",
        ],
        "priority": "MEDIUM",
    },

    "D010": {
        "title": "Disable Docker Daemon TCP Exposure",
        "description": (
            "Exposing the Docker daemon over a TCP socket (tcp://0.0.0.0:2375) without TLS allows "
            "anyone who can reach that port to fully control the Docker daemon — creating containers, "
            "reading secrets, modifying running containers, and more. Even on internal networks this "
            "is dangerous due to lateral movement opportunities."
        ),
        "impact_description": (
            "An attacker who can reach the Docker TCP port has full root-equivalent access to the host. "
            "They can create privileged containers, mount the host filesystem, read all secrets and "
            "environment variables from running containers, and completely take over the host. "
            "Shodan routinely finds thousands of exposed Docker daemons on the internet."
        ),
        "recommendation": (
            "1. Disable TCP socket access in /etc/docker/daemon.json — do not set 'hosts: tcp://...'.\n"
            "2. Use only the Unix socket: /var/run/docker.sock with appropriate group permissions.\n"
            "3. If remote access is required, enable TLS with mTLS:\n"
            "   a. Generate CA, server, and client certificates.\n"
            "   b. Configure --tlsverify, --tlscacert, --tlscert, --tlskey in daemon.json.\n"
            "   c. Distribute client certificates to authorized users only.\n"
            "4. Use SSH tunneling as an alternative: docker -H ssh://user@host ...\n"
            "5. Apply firewall rules to block port 2375/2376 from external access."
        ),
        "secure_config_example": (
            "# /etc/docker/daemon.json — Unix socket only, no TCP\n"
            "{\n"
            '  "hosts": ["unix:///var/run/docker.sock"],\n'
            '  "icc": false,\n'
            '  "log-driver": "json-file",\n'
            '  "log-opts": {"max-size": "10m", "max-file": "3"},\n'
            '  "userns-remap": "default"\n'
            "}\n\n"
            "# If TCP with mTLS is required:\n"
            "{\n"
            '  "hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2376"],\n'
            '  "tls": true,\n'
            '  "tlsverify": true,\n'
            '  "tlscacert": "/etc/docker/ca.pem",\n'
            '  "tlscert": "/etc/docker/server-cert.pem",\n'
            '  "tlskey": "/etc/docker/server-key.pem"\n'
            "}"
        ),
        "references": [
            "https://docs.docker.com/engine/security/protect-access/",
            "https://docs.docker.com/engine/security/https/",
            "https://www.cisecurity.org/benchmark/docker",
            "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf",
        ],
        "priority": "CRITICAL",
    },

    # =========================================================================
    # KUBERNETES RULES
    # =========================================================================
    "K001": {
        "title": "Disable Privileged Mode in Kubernetes Pods",
        "description": (
            "Setting privileged: true in a container's securityContext gives the container nearly "
            "all Linux capabilities and disables security modules (seccomp, AppArmor, SELinux). "
            "In Kubernetes, this is particularly dangerous because it can affect the entire node "
            "and, through node compromise, the entire cluster."
        ),
        "impact_description": (
            "A privileged Kubernetes pod can escape to the underlying node, access the node's "
            "filesystem and credentials (including kubelet credentials and service account tokens "
            "of other pods), and potentially pivot to compromise the entire Kubernetes cluster "
            "through the node's access to the API server."
        ),
        "recommendation": (
            "1. Set privileged: false (or omit the field, which defaults to false) in securityContext.\n"
            "2. Identify what the privileged mode was used for and find least-privilege alternatives.\n"
            "3. Use capabilities: add: [specific_cap] for specific needs.\n"
            "4. Enforce with a PodSecurity admission standard (Restricted or Baseline policy).\n"
            "5. Use OPA/Gatekeeper or Kyverno to prevent privileged pods cluster-wide.\n"
            "6. Audit existing pods with: kubectl get pods -A -o json | jq '.items[] | "
            "   select(.spec.containers[].securityContext.privileged==true)'"
        ),
        "secure_config_example": (
            "apiVersion: v1\n"
            "kind: Pod\n"
            "metadata:\n"
            "  name: secure-pod\n"
            "spec:\n"
            "  securityContext:\n"
            "    runAsNonRoot: true\n"
            "    runAsUser: 1000\n"
            "    seccompProfile:\n"
            "      type: RuntimeDefault\n"
            "  containers:\n"
            "  - name: app\n"
            "    image: my-image:1.2.3@sha256:abc123\n"
            "    securityContext:\n"
            "      privileged: false\n"
            "      allowPrivilegeEscalation: false\n"
            "      readOnlyRootFilesystem: true\n"
            "      capabilities:\n"
            "        drop: [\"ALL\"]\n"
            "        add: [\"NET_BIND_SERVICE\"]  # only if needed"
        ),
        "references": [
            "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
            "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/",
            "https://www.cisecurity.org/benchmark/kubernetes",
            "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf",
        ],
        "priority": "CRITICAL",
    },

    "K002": {
        "title": "Run Kubernetes Pods as Non-Root User",
        "description": (
            "Without explicit runAsNonRoot: true and a non-zero runAsUser, Kubernetes containers "
            "may run as root (UID 0). This is the most common container misconfiguration and "
            "significantly increases the impact of any application-level vulnerability, as the "
            "attacker starts with root-level access inside the container."
        ),
        "impact_description": (
            "Root access inside a Kubernetes container enables file system manipulation, credential "
            "theft from mounted secrets/configmaps, exploitation of SUID binaries, and increased "
            "likelihood of successful container escape via kernel exploits or other misconfigurations."
        ),
        "recommendation": (
            "1. Set runAsNonRoot: true in the pod or container securityContext.\n"
            "2. Set runAsUser: 1000 (or any non-zero UID) explicitly.\n"
            "3. Set runAsGroup: 1000 and fsGroup: 1000 for consistent file permissions.\n"
            "4. Ensure the container image's USER directive matches the UID in securityContext.\n"
            "5. Set allowPrivilegeEscalation: false to prevent sudo/setuid escalation.\n"
            "6. Enforce with PodSecurity Restricted policy at the namespace level:\n"
            "   kubectl label namespace prod pod-security.kubernetes.io/enforce=restricted"
        ),
        "secure_config_example": (
            "apiVersion: v1\n"
            "kind: Pod\n"
            "metadata:\n"
            "  name: nonroot-pod\n"
            "spec:\n"
            "  securityContext:\n"
            "    runAsNonRoot: true\n"
            "    runAsUser: 1000\n"
            "    runAsGroup: 1000\n"
            "    fsGroup: 1000\n"
            "  containers:\n"
            "  - name: app\n"
            "    image: my-image:1.2.3\n"
            "    securityContext:\n"
            "      allowPrivilegeEscalation: false\n"
            "      readOnlyRootFilesystem: true\n"
            "      capabilities:\n"
            "        drop: [\"ALL\"]"
        ),
        "references": [
            "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
            "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/",
            "https://www.cisecurity.org/benchmark/kubernetes",
        ],
        "priority": "HIGH",
    },

    "K003": {
        "title": "Replace HostPath Volumes with PersistentVolumeClaims",
        "description": (
            "HostPath volumes mount a directory from the Kubernetes node's filesystem directly into "
            "a pod. This breaks the isolation between the pod and the node, exposing node-level files "
            "and creating opportunities for data leakage, node compromise, and privilege escalation."
        ),
        "impact_description": (
            "A pod with hostPath access can read node credentials (kubelet kubeconfig, containerd "
            "socket), modify node configuration (/etc/cron.d, /etc/ld.so.preload), read secrets from "
            "other pods' container layers, and in some cases achieve full node compromise and "
            "subsequently cluster compromise."
        ),
        "recommendation": (
            "1. Replace hostPath volumes with PersistentVolumeClaims (PVCs) backed by appropriate "
            "   StorageClasses (EBS, GCE PD, NFS, Ceph, etc.).\n"
            "2. If hostPath is unavoidable (e.g., for DaemonSets reading node metrics), restrict it:\n"
            "   a. Use type: Directory or type: File (not type: '') to prevent creation.\n"
            "   b. Mount read-only: readOnly: true.\n"
            "   c. Use OPA/Gatekeeper to allow only specific hostPath prefixes.\n"
            "3. For temporary storage, use emptyDir volumes.\n"
            "4. For configuration, use ConfigMaps or Secrets."
        ),
        "secure_config_example": (
            "# Using PersistentVolumeClaim instead of hostPath\n"
            "apiVersion: v1\n"
            "kind: PersistentVolumeClaim\n"
            "metadata:\n"
            "  name: app-data\n"
            "spec:\n"
            "  accessModes: [ReadWriteOnce]\n"
            "  storageClassName: standard\n"
            "  resources:\n"
            "    requests:\n"
            "      storage: 10Gi\n"
            "---\n"
            "apiVersion: v1\n"
            "kind: Pod\n"
            "metadata:\n"
            "  name: secure-pod\n"
            "spec:\n"
            "  volumes:\n"
            "  - name: data\n"
            "    persistentVolumeClaim:\n"
            "      claimName: app-data\n"
            "  containers:\n"
            "  - name: app\n"
            "    image: my-image:1.2.3\n"
            "    volumeMounts:\n"
            "    - name: data\n"
            "      mountPath: /app/data"
        ),
        "references": [
            "https://kubernetes.io/docs/concepts/storage/persistent-volumes/",
            "https://kubernetes.io/docs/concepts/storage/volumes/#hostpath",
            "https://www.cisecurity.org/benchmark/kubernetes",
            "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf",
        ],
        "priority": "HIGH",
    },

    "K004": {
        "title": "Disable Host Network and Host PID Namespace Sharing",
        "description": (
            "Setting hostNetwork: true or hostPID: true causes the pod to share the respective "
            "namespace with the host node. hostNetwork exposes all host network interfaces; "
            "hostPID exposes all host processes. Both severely undermine Kubernetes isolation "
            "and are rarely needed by application workloads."
        ),
        "impact_description": (
            "With hostNetwork, an attacker can listen on arbitrary host ports, intercept node-level "
            "traffic, and access services bound to localhost on the node. With hostPID, an attacker "
            "can see (and potentially signal or ptrace) all processes on the node, including those "
            "of other pods, the kubelet, and system processes — enabling credential theft and "
            "process injection attacks."
        ),
        "recommendation": (
            "1. Set hostNetwork: false and hostPID: false in the pod spec (these are defaults).\n"
            "2. If hostNetwork is needed for performance (e.g., network-intensive DaemonSets), "
            "   restrict with NetworkPolicy and node-level firewall rules.\n"
            "3. Enforce with PodSecurity policy (Restricted/Baseline) or OPA/Gatekeeper.\n"
            "4. For debugging needs (e.g., hostPID for strace), use ephemeral containers with "
            "   time-limited access rather than permanently enabling it."
        ),
        "secure_config_example": (
            "apiVersion: v1\n"
            "kind: Pod\n"
            "metadata:\n"
            "  name: secure-pod\n"
            "spec:\n"
            "  hostNetwork: false   # explicitly false\n"
            "  hostPID: false       # explicitly false\n"
            "  hostIPC: false       # also disable host IPC sharing\n"
            "  containers:\n"
            "  - name: app\n"
            "    image: my-image:1.2.3\n"
            "    ports:\n"
            "    - containerPort: 8080  # container port, mapped via Service"
        ),
        "references": [
            "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
            "https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1/",
            "https://www.cisecurity.org/benchmark/kubernetes",
        ],
        "priority": "HIGH",
    },

    "K005": {
        "title": "Apply Least-Privilege RBAC — Avoid cluster-admin for Workloads",
        "description": (
            "RBAC (Role-Based Access Control) in Kubernetes controls what actions service accounts "
            "and users can take on the API server. Overly permissive RBAC — such as granting "
            "cluster-admin to workload service accounts, using wildcard (*) verbs/resources, or "
            "allowing access to secrets cluster-wide — dramatically increases the blast radius of "
            "any pod compromise."
        ),
        "impact_description": (
            "A compromised pod with cluster-admin can read all secrets (including other service account "
            "tokens), create privileged pods to escape to any node, modify RBAC policies, establish "
            "persistent backdoors, and completely take over the cluster. Overpermissive RBAC is one "
            "of the most common root causes of Kubernetes cluster compromise."
        ),
        "recommendation": (
            "1. Follow least-privilege: grant only the verbs and resources the workload actually needs.\n"
            "2. Use Role/RoleBinding (namespace-scoped) instead of ClusterRole/ClusterRoleBinding "
            "   where possible.\n"
            "3. Never grant cluster-admin to workload service accounts.\n"
            "4. Avoid wildcard (*) permissions in verbs or resources.\n"
            "5. Regularly audit RBAC with: kubectl auth can-i --list --as=system:serviceaccount:<ns>:<sa>\n"
            "6. Use tools like rbac-police, rakkess, or kubectl-who-can for RBAC analysis.\n"
            "7. Create dedicated service accounts per workload — never use the default SA."
        ),
        "secure_config_example": (
            "# Create a dedicated, minimal service account\n"
            "apiVersion: v1\n"
            "kind: ServiceAccount\n"
            "metadata:\n"
            "  name: myapp-sa\n"
            "  namespace: production\n"
            "automountServiceAccountToken: false  # disable if not needed\n"
            "---\n"
            "apiVersion: rbac.authorization.k8s.io/v1\n"
            "kind: Role\n"
            "metadata:\n"
            "  name: myapp-role\n"
            "  namespace: production\n"
            "rules:\n"
            "- apiGroups: [\"\"]\n"
            "  resources: [\"configmaps\"]\n"
            "  verbs: [\"get\", \"list\"]\n"
            "  resourceNames: [\"myapp-config\"]  # restrict to specific resource\n"
            "---\n"
            "apiVersion: rbac.authorization.k8s.io/v1\n"
            "kind: RoleBinding\n"
            "metadata:\n"
            "  name: myapp-rolebinding\n"
            "  namespace: production\n"
            "subjects:\n"
            "- kind: ServiceAccount\n"
            "  name: myapp-sa\n"
            "  namespace: production\n"
            "roleRef:\n"
            "  kind: Role\n"
            "  name: myapp-role\n"
            "  apiGroup: rbac.authorization.k8s.io"
        ),
        "references": [
            "https://kubernetes.io/docs/reference/access-authn-authz/rbac/",
            "https://www.cisecurity.org/benchmark/kubernetes",
            "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf",
            "https://github.com/mhausenblas/rbac-police",
        ],
        "priority": "CRITICAL",
    },

    "K006": {
        "title": "Disable Anonymous Authentication on the Kubernetes API Server",
        "description": (
            "When --anonymous-auth=true (which is the default) is set on the kube-apiserver, "
            "unauthenticated requests are allowed and assigned the system:anonymous user and "
            "system:unauthenticated group. If RBAC or ABAC grants any permissions to these "
            "principals (e.g., accidentally or for health check endpoints), attackers can "
            "interact with the cluster without credentials."
        ),
        "impact_description": (
            "If anonymous access is combined with any RBAC permissions for system:unauthenticated, "
            "attackers on the network can enumerate cluster resources, read secrets, or in misconfigured "
            "clusters, execute workloads without authentication. This has been exploited in the wild "
            "to compromise Kubernetes clusters."
        ),
        "recommendation": (
            "1. Set --anonymous-auth=false in the kube-apiserver configuration.\n"
            "2. Ensure no ClusterRoleBinding or RoleBinding grants permissions to:\n"
            "   - system:anonymous\n"
            "   - system:unauthenticated\n"
            "3. Audit with: kubectl get clusterrolebinding -o json | jq '.items[] | "
            "   select(.subjects[]?.name==\"system:unauthenticated\")'\n"
            "4. Use --authorization-mode=RBAC,Node (never AlwaysAllow).\n"
            "5. For health checks, use dedicated health probe endpoints that do not require auth."
        ),
        "secure_config_example": (
            "# /etc/kubernetes/manifests/kube-apiserver.yaml (kubeadm cluster)\n"
            "apiVersion: v1\n"
            "kind: Pod\n"
            "metadata:\n"
            "  name: kube-apiserver\n"
            "  namespace: kube-system\n"
            "spec:\n"
            "  containers:\n"
            "  - name: kube-apiserver\n"
            "    image: registry.k8s.io/kube-apiserver:v1.28.0\n"
            "    command:\n"
            "    - kube-apiserver\n"
            "    - --anonymous-auth=false\n"
            "    - --authorization-mode=Node,RBAC\n"
            "    - --enable-admission-plugins=NodeRestriction,PodSecurity\n"
            "    - --audit-log-path=/var/log/kubernetes/audit.log\n"
            "    - --audit-policy-file=/etc/kubernetes/audit-policy.yaml"
        ),
        "references": [
            "https://kubernetes.io/docs/reference/command-line-tools-reference/kube-apiserver/",
            "https://kubernetes.io/docs/concepts/security/controlling-access/",
            "https://www.cisecurity.org/benchmark/kubernetes",
            "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf",
        ],
        "priority": "CRITICAL",
    },

    "K007": {
        "title": "Define SecurityContext for All Pods and Containers",
        "description": (
            "Without a securityContext, Kubernetes uses permissive defaults that allow containers "
            "to run as root, escalate privileges, write to the root filesystem, and use all default "
            "Linux capabilities. A well-defined securityContext is the primary in-pod security "
            "control in Kubernetes and should be defined for every workload."
        ),
        "impact_description": (
            "Missing securityContext means containers may run as root with full default capabilities, "
            "writable root filesystems, and no protection against privilege escalation. This maximizes "
            "the impact of any application-level vulnerability and makes container escape attacks "
            "significantly easier."
        ),
        "recommendation": (
            "1. Define a pod-level securityContext with:\n"
            "   - runAsNonRoot: true\n"
            "   - runAsUser: <non-zero UID>\n"
            "   - fsGroup: <GID>\n"
            "   - seccompProfile: {type: RuntimeDefault}\n"
            "2. Define a container-level securityContext with:\n"
            "   - allowPrivilegeEscalation: false\n"
            "   - readOnlyRootFilesystem: true\n"
            "   - capabilities: {drop: [ALL]}\n"
            "3. Use emptyDir or PVC for writable paths.\n"
            "4. Enforce with PodSecurity admission controller at Restricted level.\n"
            "5. Scan workloads with Trivy, Kubescape, or kube-score."
        ),
        "secure_config_example": (
            "apiVersion: apps/v1\n"
            "kind: Deployment\n"
            "metadata:\n"
            "  name: secure-app\n"
            "spec:\n"
            "  template:\n"
            "    spec:\n"
            "      securityContext:\n"
            "        runAsNonRoot: true\n"
            "        runAsUser: 1000\n"
            "        runAsGroup: 1000\n"
            "        fsGroup: 1000\n"
            "        seccompProfile:\n"
            "          type: RuntimeDefault\n"
            "      containers:\n"
            "      - name: app\n"
            "        image: my-image:1.2.3\n"
            "        securityContext:\n"
            "          allowPrivilegeEscalation: false\n"
            "          readOnlyRootFilesystem: true\n"
            "          capabilities:\n"
            "            drop: [\"ALL\"]"
        ),
        "references": [
            "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/",
            "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
            "https://www.cisecurity.org/benchmark/kubernetes",
        ],
        "priority": "HIGH",
    },

    "K008": {
        "title": "Implement NetworkPolicy to Restrict Pod Traffic",
        "description": (
            "By default, Kubernetes allows all pods to communicate with all other pods in the cluster, "
            "regardless of namespace. Without NetworkPolicy objects, a compromised pod has unrestricted "
            "network access to all other workloads, databases, and internal APIs in the cluster, "
            "making lateral movement trivial."
        ),
        "impact_description": (
            "Without NetworkPolicy, an attacker who compromises any pod can probe and attack all "
            "other services in the cluster, exfiltrate data from databases, access internal admin "
            "APIs, pivot to sensitive services, and move laterally across the entire cluster network "
            "without any network-level controls."
        ),
        "recommendation": (
            "1. Enable a NetworkPolicy-supporting CNI plugin (Calico, Cilium, Weave).\n"
            "2. Apply a default-deny NetworkPolicy to each namespace:\n"
            "   - Deny all ingress by default.\n"
            "   - Deny all egress by default.\n"
            "3. Add explicit allow policies for required traffic only.\n"
            "4. Restrict egress to known external endpoints.\n"
            "5. Use namespace labels and pod selectors for fine-grained control.\n"
            "6. Test policies with network policy validators or tools like netassert."
        ),
        "secure_config_example": (
            "# Default deny all ingress and egress in a namespace\n"
            "apiVersion: networking.k8s.io/v1\n"
            "kind: NetworkPolicy\n"
            "metadata:\n"
            "  name: default-deny-all\n"
            "  namespace: production\n"
            "spec:\n"
            "  podSelector: {}  # applies to all pods\n"
            "  policyTypes: [Ingress, Egress]\n"
            "---\n"
            "# Allow specific traffic: app -> database\n"
            "apiVersion: networking.k8s.io/v1\n"
            "kind: NetworkPolicy\n"
            "metadata:\n"
            "  name: allow-app-to-db\n"
            "  namespace: production\n"
            "spec:\n"
            "  podSelector:\n"
            "    matchLabels:\n"
            "      app: database\n"
            "  policyTypes: [Ingress]\n"
            "  ingress:\n"
            "  - from:\n"
            "    - podSelector:\n"
            "        matchLabels:\n"
            "          app: myapp\n"
            "    ports:\n"
            "    - port: 5432"
        ),
        "references": [
            "https://kubernetes.io/docs/concepts/services-networking/network-policies/",
            "https://www.cisecurity.org/benchmark/kubernetes",
            "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf",
            "https://github.com/ahmetb/kubernetes-network-policy-recipes",
        ],
        "priority": "HIGH",
    },

    "K009": {
        "title": "Harden Kubelet Configuration",
        "description": (
            "The kubelet is the node agent that runs on every Kubernetes node and manages pods. "
            "Insecure kubelet configurations — such as allowing anonymous authentication, permitting "
            "unauthorized API access, not protecting kernel defaults, or exposing the read-only port "
            "— represent a major attack surface. Attackers who can reach the kubelet API can "
            "interact with pods and node resources."
        ),
        "impact_description": (
            "An insecurely configured kubelet can allow unauthenticated attackers to list running "
            "pods, read environment variables and mounted secrets, execute commands inside pods "
            "(via /exec endpoint), and in some configurations access the host filesystem. "
            "The kubelet API has been used in multiple real-world Kubernetes compromises."
        ),
        "recommendation": (
            "1. Disable anonymous authentication: --anonymous-auth=false.\n"
            "2. Set authorization mode to Webhook: --authorization-mode=Webhook.\n"
            "3. Enable --protect-kernel-defaults=true.\n"
            "4. Disable the read-only port: --read-only-port=0.\n"
            "5. Enable client certificate rotation: --rotate-certificates=true.\n"
            "6. Set --event-qps=0 and configure appropriate resource limits.\n"
            "7. Use a kubelet config file rather than command-line flags for manageability."
        ),
        "secure_config_example": (
            "# /var/lib/kubelet/config.yaml (kubelet configuration file)\n"
            "apiVersion: kubelet.config.k8s.io/v1beta1\n"
            "kind: KubeletConfiguration\n"
            "authentication:\n"
            "  anonymous:\n"
            "    enabled: false\n"
            "  webhook:\n"
            "    enabled: true\n"
            "  x509:\n"
            "    clientCAFile: /etc/kubernetes/pki/ca.crt\n"
            "authorization:\n"
            "  mode: Webhook\n"
            "protectKernelDefaults: true\n"
            "readOnlyPort: 0\n"
            "rotateCertificates: true\n"
            "serverTLSBootstrap: true\n"
            "tlsCertFile: /var/lib/kubelet/pki/kubelet.crt\n"
            "tlsPrivateKeyFile: /var/lib/kubelet/pki/kubelet.key"
        ),
        "references": [
            "https://kubernetes.io/docs/reference/config-api/kubelet-config.v1beta1/",
            "https://kubernetes.io/docs/tasks/administer-cluster/securing-a-cluster/",
            "https://www.cisecurity.org/benchmark/kubernetes",
            "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf",
        ],
        "priority": "CRITICAL",
    },

    "K010": {
        "title": "Enable TLS Encryption for etcd",
        "description": (
            "etcd is the distributed key-value store that holds all Kubernetes cluster state, "
            "including secrets (API tokens, certificates, passwords), pod specs, RBAC policies, "
            "and all other configuration. Without TLS, communication with etcd is in plaintext, "
            "and without client certificate authentication, any client that can reach etcd has "
            "full read/write access to all cluster state."
        ),
        "impact_description": (
            "An attacker who can communicate with an unsecured etcd instance has complete access "
            "to all Kubernetes secrets (including service account tokens and credentials), can "
            "modify RBAC policies to grant themselves cluster-admin, inject malicious pods, and "
            "effectively own the entire Kubernetes cluster without ever touching the API server."
        ),
        "recommendation": (
            "1. Enable TLS for etcd peer and client communication:\n"
            "   --peer-cert-file, --peer-key-file, --peer-trusted-ca-file\n"
            "   --cert-file, --key-file, --trusted-ca-file\n"
            "2. Enable client certificate authentication: --client-cert-auth=true.\n"
            "3. Enable peer certificate authentication: --peer-client-cert-auth=true.\n"
            "4. Restrict etcd access to the kube-apiserver only via firewall rules.\n"
            "5. Encrypt secrets at rest with the kube-apiserver --encryption-provider-config.\n"
            "6. Regularly rotate etcd certificates.\n"
            "7. Enable etcd audit logging."
        ),
        "secure_config_example": (
            "# etcd startup flags (or /etc/etcd/etcd.conf)\n"
            "etcd \\\n"
            "  --cert-file=/etc/etcd/pki/etcd.crt \\\n"
            "  --key-file=/etc/etcd/pki/etcd.key \\\n"
            "  --trusted-ca-file=/etc/etcd/pki/ca.crt \\\n"
            "  --client-cert-auth=true \\\n"
            "  --peer-cert-file=/etc/etcd/pki/peer.crt \\\n"
            "  --peer-key-file=/etc/etcd/pki/peer.key \\\n"
            "  --peer-trusted-ca-file=/etc/etcd/pki/ca.crt \\\n"
            "  --peer-client-cert-auth=true \\\n"
            "  --listen-client-urls=https://127.0.0.1:2379 \\\n"
            "  --advertise-client-urls=https://127.0.0.1:2379\n\n"
            "# kube-apiserver --encryption-provider-config for secrets at rest:\n"
            "# apiVersion: apiserver.config.k8s.io/v1\n"
            "# kind: EncryptionConfiguration\n"
            "# resources:\n"
            "#   - resources: [secrets]\n"
            "#     providers:\n"
            "#     - aescbc:\n"
            "#         keys:\n"
            "#         - name: key1\n"
            "#           secret: <base64-encoded-32-byte-key>"
        ),
        "references": [
            "https://etcd.io/docs/v3.5/op-guide/security/",
            "https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/",
            "https://www.cisecurity.org/benchmark/kubernetes",
            "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf",
        ],
        "priority": "CRITICAL",
    },

    "D011": {
        "title": "Secure Exposed Docker Registry API (A2)",
        "description": (
            "The Docker Registry HTTP API (default port 5000) is exposed without "
            "authentication or TLS. As shown in Choi et al. (IEEE Access 2024), "
            "unauthenticated registries leak repository lists via /v2/_catalog and "
            "allow attackers to pull private images or replace images with tampered builds."
        ),
        "impact_description": (
            "Attackers can enumerate and download proprietary container images, extract "
            "hardcoded credentials or source code, and — if registry writes/deletes are "
            "enabled — overwrite production images to deploy malicious payloads."
        ),
        "recommendation": (
            "1. Enable authentication using htpasswd, bearer token auth, or a reverse proxy.\n"
            "2. Enable TLS using REGISTRY_HTTP_TLS_CERTIFICATE and REGISTRY_HTTP_TLS_KEY.\n"
            "3. Disable image deletion (REGISTRY_STORAGE_DELETE_ENABLED=false) unless needed.\n"
            "4. Bind port 5000 to loopback or private network interfaces only (avoid 0.0.0.0).\n"
            "5. Restrict external access with firewall rules or a VPN."
        ),
        "secure_config_example": (
            "# Secure Docker Registry v2 configuration:\n"
            "docker run -d \\\n"
            "  -p 127.0.0.1:5000:5000 \\\n"
            "  -e REGISTRY_AUTH=htpasswd \\\n"
            "  -e REGISTRY_AUTH_HTPASSWD_REALM='Registry Realm' \\\n"
            "  -e REGISTRY_AUTH_HTPASSWD_PATH=/auth/htpasswd \\\n"
            "  -e REGISTRY_HTTP_TLS_CERTIFICATE=/certs/domain.crt \\\n"
            "  -e REGISTRY_HTTP_TLS_KEY=/certs/domain.key \\\n"
            "  -e REGISTRY_STORAGE_DELETE_ENABLED=false \\\n"
            "  -v /path/to/auth:/auth:ro \\\n"
            "  -v /path/to/certs:/certs:ro \\\n"
            "  registry:2.8.3"
        ),
        "references": [
            "https://distribution.github.io/distribution/about/configuration/",
            "https://docs.docker.com/registry/deploying/",
            "https://doi.org/10.1109/ACCESS.2024.3514751",
        ],
        "priority": "HIGH",
    },

    "K011": {
        "title": "Restrict and Encrypt etcd Access (A5)",
        "description": (
            "etcd is the key-value store containing all Kubernetes cluster state, "
            "including Secrets, ConfigMaps, and RBAC definitions. Exposing ports "
            "2379/2380 without client certificate authentication or TLS lets unauthorized "
            "clients read or alter the entire control plane state."
        ),
        "impact_description": (
            "Compromising etcd is equivalent to full cluster-admin takeover. Attackers can "
            "extract Secrets, service account tokens, and credentials, inject rogue pods "
            "or ClusterRoleBindings, and persist inside the cluster."
        ),
        "recommendation": (
            "1. Set --client-cert-auth=true and --peer-client-cert-auth=true on etcd.\n"
            "2. Configure CA-signed TLS certificates with --cert-file, --key-file, "
            "--trusted-ca-file, --peer-cert-file, --peer-key-file, and --peer-trusted-ca-file.\n"
            "3. Disable --auto-tls and --peer-auto-tls in production.\n"
            "4. Bind --listen-client-urls to https://127.0.0.1:2379 or a private control-plane IP.\n"
            "5. Block external access to ports 2379 and 2380 with firewall rules and NetworkPolicies.\n"
            "6. Enable encryption at rest for Secrets using an EncryptionConfiguration resource."
        ),
        "secure_config_example": (
            "# Hardened etcd static pod flags:\n"
            "command:\n"
            "  - etcd\n"
            "  - --listen-client-urls=https://127.0.0.1:2379\n"
            "  - --client-cert-auth=true\n"
            "  - --cert-file=/etc/kubernetes/pki/etcd/server.crt\n"
            "  - --key-file=/etc/kubernetes/pki/etcd/server.key\n"
            "  - --trusted-ca-file=/etc/kubernetes/pki/etcd/ca.crt\n"
            "  - --peer-client-cert-auth=true\n"
            "  - --peer-cert-file=/etc/kubernetes/pki/etcd/peer.crt\n"
            "  - --peer-key-file=/etc/kubernetes/pki/etcd/peer.key\n"
            "  - --peer-trusted-ca-file=/etc/kubernetes/pki/etcd/ca.crt\n"
            "  - --auto-tls=false\n"
            "  - --peer-auto-tls=false"
        ),
        "references": [
            "https://kubernetes.io/docs/tasks/administer-cluster/configure-upgrade-etcd/",
            "https://www.cisecurity.org/benchmark/kubernetes",
            "https://doi.org/10.1109/ACCESS.2024.3514751",
        ],
        "priority": "CRITICAL",
    },
}


class RemediationEngine:
    """
    Engine for retrieving and formatting security remediation recommendations
    for Docker and Kubernetes findings.
    """

    def __init__(self, remediation_db: Optional[dict] = None) -> None:
        """
        Initialise the engine with a remediation database.

        Args:
            remediation_db: Optional custom remediation database. Defaults to
                            the module-level REMEDIATION_DB.
        """
        self.remediation_db: dict[str, dict] = remediation_db if remediation_db is not None else REMEDIATION_DB

    def get_recommendation(self, rule_id: str) -> dict:
        """
        Return the remediation dict for a single rule_id.

        Args:
            rule_id: Rule identifier, e.g. "D001" or "K005".

        Returns:
            Remediation dict, or empty dict if rule_id is not found.
        """
        return self.remediation_db.get(rule_id, {})

    def get_recommendations_for_findings(self, findings: list[dict]) -> list[dict]:
        """
        Return enriched remediation dicts for a list of findings.

        Each returned dict is a copy of the remediation entry merged with
        ``rule_id`` and ``resource_name`` from the finding.

        Args:
            findings: List of finding dicts. Each finding should contain at
                      least ``rule_id`` and optionally ``resource_name``.

        Returns:
            List of merged remediation dicts (skipping unknown rule_ids).
        """
        results: list[dict] = []
        for finding in findings:
            rule_id = finding.get("rule_id", "")
            remediation = self.remediation_db.get(rule_id)
            if remediation is None:
                continue
            enriched = dict(remediation)
            enriched["rule_id"] = rule_id
            enriched["resource_name"] = finding.get("resource_name", "")
            results.append(enriched)
        return results

    def get_all_recommendations(self) -> list[dict]:
        """
        Return all remediation entries as a list, each with ``rule_id`` added.

        Returns:
            List of remediation dicts sorted by rule_id.
        """
        result: list[dict] = []
        for rule_id, remediation in self.remediation_db.items():
            entry = dict(remediation)
            entry["rule_id"] = rule_id
            result.append(entry)
        return sorted(result, key=lambda x: x["rule_id"])

    def get_critical_remediations(self) -> list[dict]:
        """
        Return all CRITICAL priority remediation entries.

        Returns:
            Filtered list of CRITICAL remediation dicts with ``rule_id`` added.
        """
        return [
            entry
            for entry in self.get_all_recommendations()
            if entry.get("priority") == "CRITICAL"
        ]

    def format_secure_example(self, rule_id: str) -> str:
        """
        Return the secure configuration example for a rule.

        Args:
            rule_id: Rule identifier, e.g. "D001".

        Returns:
            The secure_config_example string, or empty string if not found.
        """
        remediation = self.remediation_db.get(rule_id, {})
        return remediation.get("secure_config_example", "")
