#!/bin/bash
# ReconMind — Tool Installation Script
# Run: chmod +x setup.sh && ./setup.sh

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

echo -e "${CYAN}"
echo "╔═══════════════════════════════════════════╗"
echo "║     ReconMind — Tool Setup Script         ║"
echo "╚═══════════════════════════════════════════╝"
echo -e "${NC}"

# ── Check Go installation ──
install_go_tools() {
    if ! command -v go &>/dev/null; then
        echo -e "${YELLOW}[!] Go not found. Installing Go...${NC}"
        wget -q https://go.dev/dl/go1.22.4.linux-amd64.tar.gz
        sudo tar -C /usr/local -xzf go1.22.4.linux-amd64.tar.gz
        export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin
        echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' >> ~/.bashrc
        rm go1.22.4.linux-amd64.tar.gz
        echo -e "${GREEN}[✓] Go installed${NC}"
    else
        echo -e "${GREEN}[✓] Go already installed: $(go version)${NC}"
    fi
    export PATH=$PATH:$HOME/go/bin
}

install_tool() {
    local name=$1
    local install_cmd=$2

    if command -v "$name" &>/dev/null; then
        echo -e "${GREEN}[✓] $name already installed${NC}"
    else
        echo -e "${YELLOW}[*] Installing $name...${NC}"
        eval "$install_cmd" 2>/dev/null && \
            echo -e "${GREEN}[✓] $name installed${NC}" || \
            echo -e "${RED}[✗] $name installation failed${NC}"
    fi
}

# ── Install Go ──
install_go_tools

echo ""
echo -e "${CYAN}── Installing Go-based tools ──${NC}"

# ProjectDiscovery tools (the backbone)
install_tool "subfinder" "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
install_tool "httpx" "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest"
install_tool "nuclei" "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
install_tool "naabu" "go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
install_tool "katana" "go install -v github.com/projectdiscovery/katana/cmd/katana@latest"

# Other Go tools
install_tool "ffuf" "go install -v github.com/ffuf/ffuf/v2@latest"
install_tool "gau" "go install -v github.com/lc/gau/v2/cmd/gau@latest"
install_tool "waybackurls" "go install -v github.com/tomnomnom/waybackurls@latest"
install_tool "qsreplace" "go install -v github.com/tomnomnom/qsreplace@latest"
install_tool "gf" "go install -v github.com/tomnomnom/gf@latest"
install_tool "dalfox" "go install -v github.com/hahwul/dalfox/v2@latest"
install_tool "trufflehog" "go install -v github.com/trufflesecurity/trufflehog/v3@latest"

echo ""
echo -e "${CYAN}── Installing Python-based tools ──${NC}"

install_tool "paramspider" "pip install paramspider --break-system-packages 2>/dev/null || pip install paramspider"
install_tool "sqlmap" "pip install sqlmap --break-system-packages 2>/dev/null || pip install sqlmap"

echo ""
echo -e "${CYAN}── Installing system tools ──${NC}"

if command -v apt-get &>/dev/null; then
    install_tool "amass" "sudo apt-get install -y amass 2>/dev/null || go install -v github.com/owasp-amass/amass/v4/...@master"
    install_tool "nikto" "sudo apt-get install -y nikto"
    install_tool "whatweb" "sudo apt-get install -y whatweb"
elif command -v brew &>/dev/null; then
    install_tool "amass" "brew install amass"
    install_tool "nikto" "brew install nikto"
    install_tool "whatweb" "brew install whatweb"
else
    echo -e "${YELLOW}[!] Neither apt-get nor brew found. Install amass, nikto, whatweb manually.${NC}"
fi

echo ""
echo -e "${CYAN}── Updating Nuclei templates ──${NC}"
if command -v nuclei &>/dev/null; then
    nuclei -update-templates 2>/dev/null && echo -e "${GREEN}[✓] Nuclei templates updated${NC}" || true
fi

echo ""
echo -e "${CYAN}── Installing Ollama (free local LLM) ──${NC}"
if command -v ollama &>/dev/null; then
    echo -e "${GREEN}[✓] Ollama already installed${NC}"
else
    echo -e "${YELLOW}[*] Installing Ollama...${NC}"
    curl -fsSL https://ollama.ai/install.sh | sh 2>/dev/null && \
        echo -e "${GREEN}[✓] Ollama installed${NC}" || \
        echo -e "${YELLOW}[!] Ollama install failed. Visit https://ollama.ai${NC}"
fi

echo ""
echo -e "${CYAN}── Pulling recommended Ollama model ──${NC}"
if command -v ollama &>/dev/null; then
    echo -e "${YELLOW}[*] Pulling llama3.1:8b (this may take a while)...${NC}"
    ollama pull llama3.1:8b 2>/dev/null && \
        echo -e "${GREEN}[✓] llama3.1:8b ready${NC}" || \
        echo -e "${YELLOW}[!] Pull failed. Run manually: ollama pull llama3.1:8b${NC}"
fi

echo ""
echo -e "${CYAN}── Installing Python dependencies ──${NC}"
pip install -r requirements.txt --break-system-packages 2>/dev/null || pip install -r requirements.txt

echo ""
echo -e "${CYAN}── Setting up config ──${NC}"
if [ ! -f configs/config.yaml ]; then
    cp configs/config.example.yaml configs/config.yaml
    echo -e "${GREEN}[✓] Config created at configs/config.yaml${NC}"
    echo -e "${YELLOW}[!] Edit configs/config.yaml to add API keys (optional)${NC}"
else
    echo -e "${GREEN}[✓] Config already exists${NC}"
fi

echo ""
echo -e "${GREEN}╔═══════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║          Setup Complete!                  ║${NC}"
echo -e "${GREEN}╚═══════════════════════════════════════════╝${NC}"
echo ""
echo -e "Next steps:"
echo -e "  1. ${CYAN}Edit configs/config.yaml${NC} (add API keys if you have them)"
echo -e "  2. ${CYAN}ollama serve${NC} (start local LLM in another terminal)"
echo -e "  3. ${CYAN}python reconmind.py --target example.com${NC}"
echo ""
echo -e "Quick commands:"
echo -e "  ${CYAN}python reconmind.py --check-tools${NC}          Check tool status"
echo -e "  ${CYAN}python reconmind.py -t target.com${NC}          Full hunt"
echo -e "  ${CYAN}python reconmind.py -t target.com -p recon${NC} Recon only"
echo -e "  ${CYAN}python reconmind.py -t target.com --profile api${NC} API-focused hunt"
echo ""
