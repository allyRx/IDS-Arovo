#!/bin/bash
# =============================================================
# IDS-Arovo: Target Server Base Setup
# =============================================================
set -e

echo "=============================================="
echo "  IDS-Arovo: Setting up target server..."
echo "=============================================="

# Update system
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get upgrade -y

# Install essential packages
apt-get install -y \
    curl \
    wget \
    git \
    vim \
    htop \
    net-tools \
    tcpdump \
    iptables \
    openssh-server \
    python3 \
    python3-pip \
    python3-venv \
    nginx \
    fail2ban \
    auditd \
    audispd-plugins \
    rsyslog \
    jq

# Install Python dependencies for IDS agent
pip3 install requests psutil watchdog

# Create IDS directory
mkdir -p /opt/ids
mkdir -p /var/log/ids

# Configure SSH to allow password authentication (for brute force testing)
sed -i 's/#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config
sed -i 's/PasswordAuthentication no/PasswordAuthentication yes/' /etc/ssh/sshd_config
systemctl restart sshd

# Create test user for brute force testing
useradd -m -s /bin/bash testuser 2>/dev/null || true
echo "testuser:password123" | chpasswd

# Setup a vulnerable web application (for SQL injection & XSS testing)
mkdir -p /var/www/vulnerable-app

cat > /var/www/vulnerable-app/index.html << 'HTMLEOF'
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Vulnerable Test App</title>
    <style>
        body { font-family: Arial; padding: 40px; background: #1a1a2e; color: #eef; }
        .container { max-width: 600px; margin: 0 auto; }
        h1 { color: #e94560; }
        form { margin: 20px 0; }
        input, button { padding: 10px; margin: 5px 0; width: 100%; box-sizing: border-box; }
        button { background: #e94560; color: white; border: none; cursor: pointer; }
        .result { background: #16213e; padding: 15px; margin-top: 10px; border-radius: 5px; }
    </style>
</head>
<body>
    <div class="container">
        <h1>🎯 Vulnerable Test Application</h1>
        <p>This is a deliberately vulnerable app for IDS testing purposes.</p>
        
        <h2>Login Form</h2>
        <form action="/login.php" method="POST">
            <input type="text" name="username" placeholder="Username">
            <input type="password" name="password" placeholder="Password">
            <button type="submit">Login</button>
        </form>
        
        <h2>Search</h2>
        <form action="/search.php" method="GET">
            <input type="text" name="q" placeholder="Search...">
            <button type="submit">Search</button>
        </form>
        
        <h2>Comment</h2>
        <form action="/comment.php" method="POST">
            <input type="text" name="comment" placeholder="Leave a comment...">
            <button type="submit">Post Comment</button>
        </form>
    </div>
</body>
</html>
HTMLEOF

# Configure Nginx for vulnerable app
cat > /etc/nginx/sites-available/vulnerable-app << 'NGINXEOF'
server {
    listen 80;
    server_name _;
    
    root /var/www/vulnerable-app;
    index index.html;
    
    # Log everything for IDS monitoring
    access_log /var/log/nginx/vulnerable-app-access.log;
    error_log /var/log/nginx/vulnerable-app-error.log;
    
    location / {
        try_files $uri $uri/ =404;
    }
}
NGINXEOF

ln -sf /etc/nginx/sites-available/vulnerable-app /etc/nginx/sites-enabled/
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl restart nginx

# Configure auditd for file monitoring
cat >> /etc/audit/rules.d/ids.rules << 'AUDITEOF'
# Monitor /etc/passwd changes
-w /etc/passwd -p wa -k passwd_changes
# Monitor /etc/shadow changes
-w /etc/shadow -p wa -k shadow_changes
# Monitor SSH config
-w /etc/ssh/sshd_config -p wa -k sshd_config
# Monitor crontab
-w /var/spool/cron -p wa -k cron_changes
# Monitor sudoers
-w /etc/sudoers -p wa -k sudoers_changes
AUDITEOF

systemctl restart auditd

# Configure fail2ban
cat > /etc/fail2ban/jail.local << 'F2BEOF'
[DEFAULT]
bantime = 60
findtime = 120
maxretry = 3

[sshd]
enabled = true
port = ssh
logpath = /var/log/auth.log
F2BEOF

systemctl enable fail2ban
systemctl restart fail2ban

echo "=============================================="
echo "  Base setup complete!"
echo "=============================================="
