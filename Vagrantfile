# -*- mode: ruby -*-
# vi: set ft=ruby :

Vagrant.configure("2") do |config|
  # Target Server - Ubuntu 22.04
  config.vm.define "ids-target" do |target|
    target.vm.box = "ubuntu/jammy64"
    target.vm.hostname = "ids-target"
    
    # Private network - accessible from host
    target.vm.network "private_network", ip: "192.168.56.10"
    
    # Forward ports for web server on target
    target.vm.network "forwarded_port", guest: 80, host: 8080
    target.vm.network "forwarded_port", guest: 22, host: 2222, id: "ssh", auto_correct: true
    
    # VM Resources
    target.vm.provider "virtualbox" do |vb|
      vb.name = "IDS-Target-Server"
      vb.memory = "2048"
      vb.cpus = 2
    end
    
    # Provisioning
    target.vm.provision "shell", path: "vagrant/provision/setup.sh"
    target.vm.provision "shell", path: "vagrant/provision/install_ids.sh"
    
    # Copy IDS agent to VM
    target.vm.provision "file", source: "vagrant/provision/ids_agent.py", destination: "/tmp/ids_agent.py"
    target.vm.provision "file", source: "vagrant/provision/ids_config.json", destination: "/tmp/ids_config.json"
    target.vm.provision "file", source: "vagrant/provision/ids_agent.service", destination: "/tmp/ids_agent.service"
    
    # Setup IDS agent as service
    target.vm.provision "shell", inline: <<-SHELL
      cp /tmp/ids_agent.py /opt/ids/ids_agent.py
      cp /tmp/ids_config.json /opt/ids/ids_config.json
      cp /tmp/ids_agent.service /etc/systemd/system/ids_agent.service
      chmod +x /opt/ids/ids_agent.py
      systemctl daemon-reload
      systemctl enable ids_agent
      systemctl start ids_agent
    SHELL
  end
end
