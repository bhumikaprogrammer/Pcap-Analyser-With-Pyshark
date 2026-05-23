# We need a few tools for this job.
# pyshark helps us understand the network data from the Wireshark file.
import pyshark
# collections.Counter is a cool helper for counting how many times each IP shows up.
import collections
# The 'os' library lets us check if the capture file actually exists before we try to open it.
import os

def analyze_pcap(pcap_file):
    # First things first, let's make sure the file we're supposed to analyze is actually there.
    if not os.path.exists(pcap_file):
        # If the file is missing, we'll print a friendly error and stop.
        print(f"Error: Oops! I couldn't find the file '{pcap_file}'. Please make sure it's in the right folder.")
        # Exit the function since there's nothing to do.
        return

    # Now, let's open the .pcapng file. pyshark.FileCapture does the heavy lifting for us.
    print(f"Starting to analyze {pcap_file}. This might take a moment...")
    cap = pyshark.FileCapture(pcap_file)

    # We'll create some empty lists to store the details we find.
    packets_data = []  # This will hold details about each packet.
    source_ips = []    # This will just keep track of all the sender IPs.

    # Let's go through the capture file, one packet at a time.
    for packet in cap:
        # We only care about packets that have IP information.
        if 'IP' in packet:
            # Let's grab the interesting details from the IP layer.
            source_ip = packet.ip.src            # Who sent the packet?
            destination_ip = packet.ip.dst       # Who received it?
            protocol = packet.ip.proto           # What protocol (e.g., TCP, UDP) was used?
            length = int(packet.length)          # How big was the packet in bytes?

            # Store all these details together in a dictionary for easy access later.
            packets_data.append({
                'source_ip': source_ip,
                'destination_ip': destination_ip,
                'protocol': protocol,
                'length': length
            })
            # We'll also add the source IP to our list for counting later.
            source_ips.append(source_ip)

    # It's good practice to close the file when we're done reading it.
    cap.close()

    # Now for the fun part! Let's count how many packets each IP address sent.
    # collections.Counter is perfect for this. It turns our list of IPs into a summary.
    ip_counts = collections.Counter(source_ips)
    # Let's find out who the biggest "talkers" are. .most_common(5) gives us the top 5.
    top_talkers = ip_counts.most_common(5)

    # Next, we'll hunt for "suspicious" IPs.
    # We'll define "suspicious" as any IP that sent more than 100 packets.
    suspicious_ips = []
    # Go through our summary of IP counts.
    for ip, count in ip_counts.items():
        # If an IP is a big talker, flag it!
        if count > 100:
            # Add the suspicious IP and how many packets it sent to our list.
            suspicious_ips.append((ip, count))

    # Finally, let's create a beautiful HTML report with our findings.
    generate_html_report(top_talkers, suspicious_ips)
    print("Analysis complete! Check out the 'report.html' file.")

def generate_html_report(top_talkers, suspicious_ips):
    # This function builds the HTML file that will be our final report.
    report_filename = 'report.html'
    # We'll open the file and use 'w' to write to it. This will create the file if it doesn't exist.
    with open(report_filename, 'w') as f:
        # Here we write the HTML structure. It's like building a skeleton for a webpage.
        # The <style> section is for CSS, which makes the report look clean and professional.
        f.write('''<html>
<head>
    <title>Pcap Analysis Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background-color: #f9f9f9; }
        h1, h2 { color: #2c3e50; border-bottom: 2px solid #3498db; padding-bottom: 10px; }
        table { border-collapse: collapse; width: 60%; margin-top: 20px; box-shadow: 0 2px 3px rgba(0,0,0,0.1); }
        th, td { border: 1px solid #ddd; padding: 12px; text-align: left; }
        th { background-color: #3498db; color: white; }
        tr:nth-child(even) { background-color: #f2f2f2; }
        .suspicious { color: #e74c3c; font-weight: bold; }
        p { font-size: 1.1em; }
    </style>
</head>
<body>
    <h1>Pcap Analysis Report</h1>

    <h2>Top 5 Talkers (by packet count)</h2>
    <table>
        <tr><th>Source IP</th><th>Packet Count</th></tr>
''')
        # Now, we fill in the table with the top talkers we found earlier.
        for ip, count in top_talkers:
            f.write(f'        <tr><td>{ip}</td><td>{count}</td></tr>\n')
        f.write('    </table>\n')

        # Next, we create the section for suspicious IPs.
        f.write('    <h2>Suspicious IPs (more than 100 packets)</h2>\n')
        # Only create a table if we actually found any suspicious IPs.
        if suspicious_ips:
            f.write('    <table>\n')
            f.write('        <tr><th>Source IP</th><th>Packet Count</th></tr>\n')
            # Fill the table with the suspicious IPs, making them stand out with a special style.
            for ip, count in suspicious_ips:
                f.write(f'        <tr><td class="suspicious">{ip}</td><td class="suspicious">{count}</td></tr>\n')
            f.write('    </table>\n')
        else:
            # If everything looks normal, we'll just say so.
            f.write('    <p>No suspicious activity found. Looks all clear!</p>\n')

        # And we're done! Let's close up the HTML tags.
        f.write('''</body>
</html>
''')

# This is the entry point of our script. When you run `python pcap_analyzer.py`, this is where it starts.
if __name__ == "__main__":
    # We'll tell the script which file to look for.
    pcap_file = 'Wire.pcapng'
    # And here we kick off the whole analysis process.
    analyze_pcap(pcap_file)