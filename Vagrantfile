
Vagrant.configure("2") do |config|
  config.vm.box = "bento/ubuntu-24.04"
  config.vm.box_check_update = false

  #-----router-----

  config.vm.define "router" do |machine|
    machine.vm.hostname = "router"
    machine.vm.network "private_network",
      ip: "10.10.10.1",
      netmask: "255.255.255.0",
      virtualbox__intnet: "zone-clients"

    machine.vm.network "private_network",
      ip: "10.10.20.1",
      netmask: "255.255.255.0",
      virtualbox__intnet: "zone-dns"

    machine.vm.network "private_network",
      ip: "10.10.30.1",
      netmask: "255.255.255.0",
      virtualbox__intnet: "zone-supervision"

    machine.vm.provider "virtualbox" do |vb|
      vb.name = "dnslab-router"
      vb.memory = 512
      vb.cpus = 1
    end

    # Enable IPv4 forwarding automatically
    machine.vm.provision "forwarding",
      type: "shell",
      run: "always",
      inline: <<-SHELL
        echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/99-lab-router.conf
        sysctl --system > /dev/null
        echo "IP forwarding: $(cat /proc/sys/net/ipv4/ip_forward)"
      SHELL
  end

#-----client-----
  config.vm.define "client" do |machine|
    machine.vm.hostname = "client"

    machine.vm.network "private_network",
      ip: "10.10.10.10",
      netmask: "255.255.255.0",
      virtualbox__intnet: "zone-clients"

    machine.vm.provider "virtualbox" do |vb|
      vb.name = "dnslab-client"
      vb.memory = 512
      vb.cpus = 1
    end
    #automatically add routes
    machine.vm.provision "routes",
      type: "shell",
      run: "always",
      inline: <<-SHELL
        ip route replace 10.10.20.0/24 via 10.10.10.1
        ip route replace 10.10.30.0/24 via 10.10.10.1
        resolvectl dns eth1 10.10.10.20
        resolvectl domain eth1 '~.'
        resolvectl default-route eth1 yes
        resolvectl default-route eth0 no
        resolvectl flush-caches
        echo "Client routes configured"
      SHELL
    # automatically install client tools (kdig + HTTP/2 client for DoH scenarios)
    machine.vm.provision "client-tools",
      type: "shell",
      run: "once",
      inline: "DEBIAN_FRONTEND=noninteractive apt-get update -qq && apt-get install -y -qq knot-dnsutils python3-httpx python3-h2"

    # keep client clock synchronized for supervision / ML window matching
    machine.vm.provision "client-ntp",
      type: "shell",
      run: "always",
      path: "monitoring/setup-ntp.sh"
  end

#-----Primary DNS-----
  config.vm.define "primary" do |machine|
    machine.vm.hostname = "primary"

    machine.vm.network "private_network",
      ip: "10.10.20.30",
      netmask: "255.255.255.0",
      virtualbox__intnet: "zone-dns"

    machine.vm.provider "virtualbox" do |vb|
      vb.name = "dnslab-primary"
      vb.memory = 512
      vb.cpus = 1
    end
    #automatically add routes 
    machine.vm.provision "routes",
      type: "shell",
      run: "always",
      inline: <<-SHELL
        ip route replace 10.10.10.0/24 via 10.10.20.1
        ip route replace 10.10.30.0/24 via 10.10.20.1
        echo "Primary routes configured"
      SHELL
    
    # automatically install and configure BIND9 Primary
    machine.vm.provision "bind9-primary",
    type: "shell",
    run: "once",
    inline: <<-SHELL
    bash /vagrant/dns/bind9/setup-bind9.sh primary
     SHELL
    # automatically install and configure DNSSEC on Primary
    machine.vm.provision "dnssec-primary",
    type: "shell",
    run: "once",
    inline: "bash /vagrant/dnssec/scripts/setup-primary.sh"

    machine.vm.provision "monitoring-bind-primary",
      type: "shell",
      path: "monitoring/setup-bind-monitoring.sh"

    machine.vm.provision "primary-ntp",
      type: "shell",
      run: "always",
      path: "monitoring/setup-ntp.sh"
  end

#-----Secondary DNS-----
  config.vm.define "secondary" do |machine|
    machine.vm.hostname = "secondary"

    machine.vm.network "private_network",
      ip: "10.10.20.31",
      netmask: "255.255.255.0",
      virtualbox__intnet: "zone-dns"

    machine.vm.provider "virtualbox" do |vb|
      vb.name = "dnslab-secondary"
      vb.memory = 512
      vb.cpus = 1
    end

    machine.vm.provision "routes",
      type: "shell",
      run: "always",
      inline: <<-SHELL
        ip route replace 10.10.10.0/24 via 10.10.20.1
        ip route replace 10.10.30.0/24 via 10.10.20.1
        echo "Secondary routes configured"
      SHELL
  
  # automatically install and configure BIND9 Secondary
    machine.vm.provision "bind9-secondary",
        type: "shell",
        run: "once",
        inline: <<-SHELL
        bash /vagrant/dns/bind9/setup-bind9.sh secondary
    SHELL

    machine.vm.provision "monitoring-bind-secondary",
      type: "shell",
      path: "monitoring/setup-bind-monitoring.sh"

    machine.vm.provision "secondary-ntp",
      type: "shell",
      run: "always",
      path: "monitoring/setup-ntp.sh"
  end
 #-----resolver-----
  config.vm.define "resolver" do |machine|
    machine.vm.hostname = "resolver"

    machine.vm.network "private_network",
      ip: "10.10.10.20",
      netmask: "255.255.255.0",
      virtualbox__intnet: "zone-clients"

    machine.vm.provider "virtualbox" do |vb|
      vb.name = "dnslab-resolver"
      vb.memory = 1024
      vb.cpus = 1
    end

    machine.vm.provision "routes",
      type: "shell",
      run: "always",
      inline: <<-SHELL
        ip route replace 10.10.20.0/24 via 10.10.10.1
        ip route replace 10.10.30.0/24 via 10.10.10.1
        echo "Resolver routes configured"
      SHELL

    machine.vm.provision "shell",
      path: "dns/unbound/install-unbound.sh"

    # automatically install and configure DNSSEC on Resolver
      machine.vm.provision "dnssec-resolver",
      type: "shell",
      run: "once",  
      inline: "bash /vagrant/dnssec/scripts/setup-resolver.sh"
    # automatically install and configure DoH on Resolver  
      machine.vm.provision "dot-doh-resolver",
      type: "shell",
      run: "once",
      inline: "bash /vagrant/dot-doh-certificats/install-dot-doh.sh"
    
    machine.vm.provision "monitoring-resolver",
      type: "shell",
      path: "monitoring/setup-resolver-monitoring.sh"

    machine.vm.provision "resolver-ntp",
      type: "shell",
      run: "always",
      path: "monitoring/setup-ntp.sh"
  end

#-----supervision-----
  config.vm.define "supervision" do |machine|
    machine.vm.hostname = "supervision"

    machine.vm.network "private_network",
      ip: "10.10.30.50",
      netmask: "255.255.255.0",
      virtualbox__intnet: "zone-supervision"

    machine.vm.provider "virtualbox" do |vb|
      vb.name = "dnslab-supervision"
      vb.memory = 1536
      vb.cpus = 1
    end

    machine.vm.provision "routes",
      type: "shell",
      run: "always",
      inline: <<-SHELL
        ip route replace 10.10.10.0/24 via 10.10.30.1
        ip route replace 10.10.20.0/24 via 10.10.30.1
        echo "Supervision routes configured"
      SHELL

    machine.vm.provision "supervision",
      type: "shell",
      path: "monitoring/setup-supervision.sh"

    machine.vm.provision "supervision-ntp",
      type: "shell",
      run: "always",
      path: "monitoring/setup-ntp.sh"
  end
  
#-----attacker-----
  config.vm.define "attacker", autostart: false do |machine|
    machine.vm.hostname = "attacker"

    machine.vm.network "private_network",
      ip: "10.10.10.40",
      netmask: "255.255.255.0",
      virtualbox__intnet: "zone-clients"

    machine.vm.provider "virtualbox" do |vb|
      vb.name = "dnslab-attacker"
      vb.memory = 512
      vb.cpus = 1
    end

    machine.vm.provision "routes",
      type: "shell",
      run: "always",
      inline: <<-SHELL
        ip route replace 10.10.20.0/24 via 10.10.10.1
        ip route replace 10.10.30.0/24 via 10.10.10.1
        echo "Attacker routes configured"
      SHELL

    machine.vm.provision "attacker-ntp",
      type: "shell",
      run: "always",
      path: "monitoring/setup-ntp.sh"
  end 
end
