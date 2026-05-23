# Wireshark Pcap Analyzer

This simple Python script reads a Wireshark network capture file (`.pcapng`) and generates a clean, easy-to-read HTML report summarizing the network traffic.

It's designed to help you quickly identify the most active devices on your network and flag any that might be unusually busy.

## Features

-   **Packet Analysis:** Reads and analyzes each packet in a `.pcapng` file.
-   **Top Talkers:** Identifies the top 5 most active IP addresses based on the number of packets sent.
-   **Suspicious IP Flagging:** Flags any IP address that has sent more than 100 packets.
-   **HTML Report:** Generates a clean and modern `report.html` file to display the results.

## How to Use

Follow these steps to get started:

### 1. Prerequisites

Make sure you have the following installed:

-   **Python 3:** If you don't have it, you can download it from [python.org](https://www.python.org/).
-   **pyshark:** This is the Python library that lets us read the capture file. You can install it by running the following command in your terminal:
    ```bash
    pip install pyshark
    ```
-   **Wireshark:** `pyshark` requires Wireshark to be installed on your system. You can download it from [wireshark.org](https://www.wireshark.org/).

### 2. Setup

1.  Clone or download this project into a folder on your computer.
2.  Place your Wireshark capture file (e.g., `Wire.pcapng`) into the same folder as the `pcap_analyzer.py` script.

### 3. Run the Script

1.  Open your terminal (Command Prompt, PowerShell, etc.).
2.  Navigate to the project folder:
    ```bash
    cd path\to\your\project\folder
    ```
3.  Run the script:
    ```bash
    python pcap_analyzer.py
    ```

The script will then analyze the file and create a `report.html` in the same folder. Just double-click the HTML file to view your report in any web browser!