
from scapy.all import sniff, IP, TCP, UDP, ICMP
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import threading
import queue
import csv
from datetime import datetime

# ================= CONFIGURATION =================

packet_queue = queue.Queue()
captured_packets = []

running = False
capture_thread = None

total_packets = 0
tcp_packets = 0
udp_packets = 0
icmp_packets = 0
other_packets = 0

# ================= PACKET ANALYSIS =================

def analyze_packet(packet):

    global packet_queue

    if IP in packet:

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
        packet_size = len(packet)

        if TCP in packet:
            protocol = "TCP"
            source_port = packet[TCP].sport
            destination_port = packet[TCP].dport

        elif UDP in packet:
            protocol = "UDP"
            source_port = packet[UDP].sport
            destination_port = packet[UDP].dport

        elif ICMP in packet:
            protocol = "ICMP"
            source_port = "-"
            destination_port = "-"

        else:
            protocol = "Other"
            source_port = "-"
            destination_port = "-"

        record = {
            "Time": datetime.now().strftime("%H:%M:%S"),
            "Source IP": source_ip,
            "Destination IP": destination_ip,
            "Protocol": protocol,
            "Source Port": source_port,
            "Destination Port": destination_port,
            "Packet Size": packet_size
        }

        packet_queue.put(record)


# ================= PACKET CAPTURE =================

def capture_packets():

    try:
        sniff(
            prn=analyze_packet,
            store=False,
            filter="ip",
            stop_filter=lambda packet: not running
        )

    except Exception as error:
        packet_queue.put({"Error": str(error)})


def start_capture():

    global running, capture_thread

    if running:
        return

    running = True

    status_label.config(
        text="● CAPTURING",
        fg="#22C55E"
    )

    start_button.config(state="disabled")
    stop_button.config(state="normal")

    capture_thread = threading.Thread(
        target=capture_packets,
        daemon=True
    )

    capture_thread.start()


def stop_capture():

    global running

    running = False

    status_label.config(
        text="● STOPPED",
        fg="#EF4444"
    )

    start_button.config(state="normal")
    stop_button.config(state="disabled")


# ================= DASHBOARD =================

root = tk.Tk()

root.title("NETSCOPE - Network Traffic Analyzer")
root.geometry("1200x720")
root.configure(bg="#101820")

style = ttk.Style()
style.theme_use("clam")

style.configure(
    "Treeview",
    background="#192A38",
    foreground="white",
    fieldbackground="#192A38",
    rowheight=30
)

style.configure(
    "Treeview.Heading",
    background="#263B50",
    foreground="white",
    font=("Arial", 10, "bold")
)

style.map(
    "Treeview",
    background=[("selected", "#0369A1")]
)

# ================= HEADER =================

header = tk.Label(
    root,
    text="NETSCOPE",
    font=("Arial", 25, "bold"),
    bg="#101820",
    fg="#38BDF8"
)

header.pack(pady=(15, 3))

subtitle = tk.Label(
    root,
    text="REAL-TIME NETWORK TRAFFIC ANALYZER",
    font=("Arial", 10),
    bg="#101820",
    fg="#94A3B8"
)

subtitle.pack()

# ================= COUNTERS =================

counter_frame = tk.Frame(root, bg="#101820")
counter_frame.pack(pady=20)

def create_counter(title, color):

    frame = tk.Frame(
        counter_frame,
        bg="#192A38",
        width=210,
        height=90
    )

    frame.pack(side="left", padx=9)
    frame.pack_propagate(False)

    tk.Label(
        frame,
        text=title,
        bg="#192A38",
        fg="#CBD5E1",
        font=("Arial", 10, "bold")
    ).pack(pady=(12, 3))

    value = tk.Label(
        frame,
        text="0",
        bg="#192A38",
        fg=color,
        font=("Arial", 23, "bold")
    )

    value.pack()

    return value


total_label = create_counter("TOTAL PACKETS", "#38BDF8")
tcp_label = create_counter("TCP PACKETS", "#22C55E")
udp_label = create_counter("UDP PACKETS", "#FACC15")
icmp_label = create_counter("ICMP PACKETS", "#C084FC")

# ================= CONTROL PANEL =================

control_frame = tk.Frame(root, bg="#101820")
control_frame.pack(pady=10)

status_label = tk.Label(
    control_frame,
    text="● STOPPED",
    bg="#101820",
    fg="#EF4444",
    font=("Arial", 11, "bold")
)

status_label.pack(side="left", padx=15)

start_button = tk.Button(
    control_frame,
    text="START CAPTURE",
    command=start_capture,
    bg="#15803D",
    fg="white",
    font=("Arial", 10, "bold"),
    padx=15,
    pady=7
)

start_button.pack(side="left", padx=8)

stop_button = tk.Button(
    control_frame,
    text="STOP CAPTURE",
    command=stop_capture,
    bg="#B91C1C",
    fg="white",
    font=("Arial", 10, "bold"),
    padx=15,
    pady=7,
    state="disabled"
)

stop_button.pack(side="left", padx=8)

# ================= PROTOCOL FILTER =================

filter_frame = tk.Frame(root, bg="#101820")
filter_frame.pack(pady=12)

tk.Label(
    filter_frame,
    text="PROTOCOL FILTER:",
    bg="#101820",
    fg="white",
    font=("Arial", 10, "bold")
).pack(side="left", padx=8)

protocol_filter = tk.StringVar(value="ALL")

filter_box = ttk.Combobox(
    filter_frame,
    textvariable=protocol_filter,
    values=["ALL", "TCP", "UDP", "ICMP", "Other"],
    state="readonly",
    width=15
)

filter_box.pack(side="left")

# ================= PACKET TABLE =================

table_frame = tk.Frame(root, bg="#101820")
table_frame.pack(fill="both", expand=True, padx=20, pady=12)

columns = (
    "Time",
    "Source IP",
    "Destination IP",
    "Protocol",
    "Source Port",
    "Destination Port",
    "Packet Size"
)

tree = ttk.Treeview(
    table_frame,
    columns=columns,
    show="headings"
)

for column in columns:

    tree.heading(column, text=column)
    tree.column(column, width=150, anchor="center")

scrollbar = ttk.Scrollbar(
    table_frame,
    orient="vertical",
    command=tree.yview
)

tree.configure(yscrollcommand=scrollbar.set)

tree.pack(side="left", fill="both", expand=True)
scrollbar.pack(side="right", fill="y")


def refresh_table():

    selected = protocol_filter.get()

    for item in tree.get_children():
        tree.delete(item)

    for record in captured_packets[-200:]:

        if selected == "ALL" or record["Protocol"] == selected:

            tree.insert(
                "",
                "end",
                values=tuple(record[column] for column in columns)
            )


filter_box.bind(
    "<<ComboboxSelected>>",
    lambda event: refresh_table()
)

# ================= CSV EXPORT =================

def export_csv():

    if not captured_packets:

        messagebox.showwarning(
            "No Data",
            "No packets available to export."
        )

        return

    filename = filedialog.asksaveasfilename(
        defaultextension=".csv",
        initialfile="NetScope_Report.csv",
        filetypes=[("CSV Files", "*.csv")]
    )

    if filename:

        with open(filename, "w", newline="") as file:

            writer = csv.DictWriter(
                file,
                fieldnames=columns
            )

            writer.writeheader()
            writer.writerows(captured_packets)

        messagebox.showinfo(
            "Success",
            "CSV report exported successfully!"
        )


export_button = tk.Button(
    root,
    text="EXPORT CSV REPORT",
    command=export_csv,
    bg="#0369A1",
    fg="white",
    font=("Arial", 10, "bold"),
    padx=18,
    pady=8
)

export_button.pack(pady=12)

# ================= LIVE DASHBOARD UPDATE =================

def update_dashboard():

    global total_packets, tcp_packets
    global udp_packets, icmp_packets, other_packets

    while not packet_queue.empty():

        record = packet_queue.get()

        if "Error" in record:

            stop_capture()

            messagebox.showerror(
                "Capture Error",
                record["Error"]
            )

            continue

        captured_packets.append(record)

        total_packets += 1

        if record["Protocol"] == "TCP":
            tcp_packets += 1

        elif record["Protocol"] == "UDP":
            udp_packets += 1

        elif record["Protocol"] == "ICMP":
            icmp_packets += 1

        else:
            other_packets += 1

        total_label.config(text=str(total_packets))
        tcp_label.config(text=str(tcp_packets))
        udp_label.config(text=str(udp_packets))
        icmp_label.config(text=str(icmp_packets))

        selected = protocol_filter.get()

        if selected == "ALL" or selected == record["Protocol"]:

            tree.insert(
                "",
                "end",
                values=tuple(record[column] for column in columns)
            )

            children = tree.get_children()

            if len(children) > 200:
                tree.delete(children[0])

    root.after(200, update_dashboard)


# ================= APPLICATION EXIT =================

def close_application():

    global running

    running = False
    root.destroy()


root.protocol("WM_DELETE_WINDOW", close_application)

root.after(200, update_dashboard)

root.mainloop()
