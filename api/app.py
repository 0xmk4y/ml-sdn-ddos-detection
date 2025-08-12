from flask import Flask, render_template, jsonify
import requests
import json
from datetime import datetime, timedelta
from collections import defaultdict, deque
import threading
import time
import concurrent.futures
from functools import wraps

app = Flask(__name__)

# Ryu REST API configuration
RYU_API_BASE = "http://localhost:8080"  # Default Ryu REST API port
STATS_HISTORY = deque(maxlen=100)  # Keep last 100 measurements (100 seconds of data)
STATS_LOCK = threading.Lock()

# Cache for switch information to reduce API calls during DDoS
SWITCH_CACHE = {}
SWITCH_CACHE_LOCK = threading.Lock()
CACHE_TIMEOUT = 5  # seconds

def with_timeout(timeout_seconds=3):
    """Decorator to add timeout handling to API calls"""
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            try:
                return func(*args, **kwargs)
            except requests.exceptions.Timeout:
                print(f"Timeout in {func.__name__}")
                return None
            except requests.exceptions.ConnectionError:
                print(f"Connection error in {func.__name__}")
                return None
            except Exception as e:
                print(f"Error in {func.__name__}: {e}")
                return None
        return wrapper
    return decorator

class FlowMonitor:
    def __init__(self):
        self.previous_flows = {}
        self.flow_rates = defaultdict(list)
        self.api_timeout = 2  # Reduced timeout for faster failure during DDoS
        
    @with_timeout(3)
    def get_all_switches(self):
        """Get all connected switches with timeout"""
        try:
            response = requests.get(f"{RYU_API_BASE}/stats/switches", timeout=self.api_timeout)
            return response.json() if response.status_code == 200 else []
        except Exception as e:
            print(f"Error getting switches: {e}")
            return []
    
    @with_timeout(3)
    def get_flow_stats(self, dpid):
        """Get flow statistics for a specific switch with timeout"""
        try:
            response = requests.get(f"{RYU_API_BASE}/stats/flow/{dpid}", timeout=self.api_timeout)
            return response.json() if response.status_code == 200 else {}
        except Exception as e:
            print(f"Error getting flow stats for switch {dpid}: {e}")
            return {}
    
    @with_timeout(3)
    def get_port_stats(self, dpid):
        """Get port statistics for a specific switch with timeout"""
        try:
            response = requests.get(f"{RYU_API_BASE}/stats/port/{dpid}", timeout=self.api_timeout)
            return response.json() if response.status_code == 200 else {}
        except Exception as e:
            print(f"Error getting port stats for switch {dpid}: {e}")
            return {}
    
    def get_switch_info_parallel(self, switches):
        """Get switch information using parallel requests with timeout"""
        switch_info = []
        
        if not switches:
            return switch_info
        
        def get_single_switch_info(dpid):
            try:
                # Check cache first
                with SWITCH_CACHE_LOCK:
                    cache_key = f"switch_{dpid}"
                    if cache_key in SWITCH_CACHE:
                        cached_data, timestamp = SWITCH_CACHE[cache_key]
                        if time.time() - timestamp < CACHE_TIMEOUT:
                            return cached_data
                
                # If not in cache or expired, fetch new data
                port_data = self.get_port_stats(dpid)
                flow_data = self.get_flow_stats(dpid)
                
                if port_data is None or flow_data is None:
                    # Return cached data if available, even if expired
                    with SWITCH_CACHE_LOCK:
                        if cache_key in SWITCH_CACHE:
                            cached_data, _ = SWITCH_CACHE[cache_key]
                            return cached_data
                    return None
                
                port_count = len(port_data.get(str(dpid), []))
                flow_count = len([f for f in flow_data.get(str(dpid), []) if f.get('priority', 0) > 0])
                
                result = {
                    'dpid': dpid,
                    'ports': port_count,
                    'flows': flow_count,
                    'status': 'active'
                }
                
                # Cache the result
                with SWITCH_CACHE_LOCK:
                    SWITCH_CACHE[cache_key] = (result, time.time())
                
                return result
                
            except Exception as e:
                print(f"Error getting info for switch {dpid}: {e}")
                # Return cached data if available
                with SWITCH_CACHE_LOCK:
                    cache_key = f"switch_{dpid}"
                    if cache_key in SWITCH_CACHE:
                        cached_data, _ = SWITCH_CACHE[cache_key]
                        cached_data['status'] = 'timeout'
                        return cached_data
                
                return {
                    'dpid': dpid,
                    'ports': 0,
                    'flows': 0,
                    'status': 'error'
                }
        
        # Use ThreadPoolExecutor with timeout for parallel requests
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
            # Submit all tasks
            future_to_dpid = {
                executor.submit(get_single_switch_info, dpid): dpid 
                for dpid in switches
            }
            
            # Collect results with overall timeout
            for future in concurrent.futures.as_completed(future_to_dpid, timeout=5):
                try:
                    result = future.result()
                    if result:
                        switch_info.append(result)
                except concurrent.futures.TimeoutError:
                    dpid = future_to_dpid[future]
                    print(f"Timeout getting info for switch {dpid}")
                    switch_info.append({
                        'dpid': dpid,
                        'ports': 0,
                        'flows': 0,
                        'status': 'timeout'
                    })
                except Exception as e:
                    dpid = future_to_dpid[future]
                    print(f"Exception getting info for switch {dpid}: {e}")
        
        return switch_info
    
    def collect_stats(self):
        """Collect statistics from all switches with improved error handling"""
        switches = self.get_all_switches()
        if switches is None:
            switches = []
            
        timestamp = datetime.now()
        
        total_flows = 0
        total_packets = 0
        total_bytes = 0
        flow_details = []
        port_stats = []
        
        # Use parallel processing for switch data collection during high load
        if len(switches) > 0:
            try:
                # Use ThreadPoolExecutor for parallel API calls with timeout
                with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
                    # Submit flow stats tasks
                    flow_futures = {
                        executor.submit(self.get_flow_stats, dpid): dpid 
                        for dpid in switches
                    }
                    
                    # Process completed flow stats with timeout
                    for future in concurrent.futures.as_completed(flow_futures, timeout=4):
                        try:
                            dpid = flow_futures[future]
                            flow_data = future.result()
                            
                            if flow_data and str(dpid) in flow_data:
                                flows = flow_data[str(dpid)]
                                
                                for flow in flows:
                                    if flow.get('priority', 0) > 0:
                                        total_flows += 1
                                        total_packets += flow.get('packet_count', 0)
                                        total_bytes += flow.get('byte_count', 0)
                                        
                                        match = flow.get('match', {})
                                        flow_info = {
                                            'dpid': dpid,
                                            'priority': flow.get('priority', 0),
                                            'duration': flow.get('duration_sec', 0),
                                            'packet_count': flow.get('packet_count', 0),
                                            'byte_count': flow.get('byte_count', 0),
                                            'ip_src': match.get('ipv4_src', 'N/A'),
                                            'ip_dst': match.get('ipv4_dst', 'N/A'),
                                            'tcp_src': match.get('tcp_src', match.get('udp_src', 0)),
                                            'tcp_dst': match.get('tcp_dst', match.get('udp_dst', 0)),
                                            'ip_proto': match.get('ip_proto', 0),
                                            'in_port': match.get('in_port', 0)
                                        }
                                        
                                        duration = max(flow.get('duration_sec', 1), 1)
                                        flow_info['packet_rate'] = flow_info['packet_count'] / duration
                                        flow_info['byte_rate'] = flow_info['byte_count'] / duration
                                        
                                        flow_details.append(flow_info)
                        
                        except concurrent.futures.TimeoutError:
                            print(f"Timeout collecting flow stats")
                            break
                        except Exception as e:
                            print(f"Error processing flow stats: {e}")
                            
            except Exception as e:
                print(f"Error in parallel flow stats collection: {e}")
        
        stats_snapshot = {
            'timestamp': timestamp,
            'total_flows': total_flows,
            'total_packets': total_packets,
            'total_bytes': total_bytes,
            'switches': switches,
            'flow_details': sorted(flow_details, key=lambda x: x['packet_count'], reverse=True)[:20],  # Limit to top 20
            'port_stats': port_stats
        }
        
        with STATS_LOCK:
            STATS_HISTORY.append(stats_snapshot)
        
        return stats_snapshot

monitor = FlowMonitor()

def background_monitoring():
    """Background thread to continuously collect statistics"""
    error_count = 0
    max_errors = 5
    
    while True:
        try:
            monitor.collect_stats()
            error_count = 0  # Reset error count on success
            time.sleep(1)  # Collect stats every 1 second for real-time monitoring
        except Exception as e:
            print(f"Background monitoring error: {e}")
            error_count += 1
            if error_count >= max_errors:
                print("Too many consecutive errors, increasing sleep time")
                time.sleep(5)
                error_count = 0
            else:
                time.sleep(2)

# Start background monitoring
monitoring_thread = threading.Thread(target=background_monitoring, daemon=True)
monitoring_thread.start()

def get_flow_stats_summary():
    """Get summarized flow statistics for charts"""
    with STATS_LOCK:
        if not STATS_HISTORY:
            return {
                'timestamps': [],
                'flow_counts': [],
                'packet_totals': [],
                'byte_totals': [],
                'packet_rates': [],
                'top_flows': []
            }
        
        # Get last 60 measurements for charts (1 minute of data)
        recent_stats = list(STATS_HISTORY)[-60:]
        
        timestamps = [stat['timestamp'].strftime('%H:%M:%S') for stat in recent_stats]
        flow_counts = [stat['total_flows'] for stat in recent_stats]
        packet_totals = [stat['total_packets'] for stat in recent_stats]
        byte_totals = [stat['total_bytes'] for stat in recent_stats]
        
        # Calculate rates (packets per second between measurements)
        packet_rates = []
        for i in range(1, len(recent_stats)):
            time_diff = (recent_stats[i]['timestamp'] - recent_stats[i-1]['timestamp']).total_seconds()
            packet_diff = recent_stats[i]['total_packets'] - recent_stats[i-1]['total_packets']
            rate = packet_diff / max(time_diff, 1)
            packet_rates.append(max(0, rate))
        packet_rates = [0] + packet_rates
        
        # Get top flows from latest measurement
        latest = STATS_HISTORY[-1]
        top_flows = latest['flow_details'][:10]
        
        return {
            'timestamps': timestamps,
            'flow_counts': flow_counts,
            'packet_totals': packet_totals,
            'byte_totals': byte_totals,
            'packet_rates': packet_rates,
            'top_flows': top_flows
        }

def get_current_status():
    """Get current system status"""
    with STATS_LOCK:
        if not STATS_HISTORY:
            return {
                'status': '🔄 Initializing...',
                'total_flows': 0,
                'total_switches': 0,
                'last_update': 'Never',
                'packet_rate': 0,
                'byte_rate': 0
            }
        
        latest = STATS_HISTORY[-1]
        flow_count = latest['total_flows']
        
        # Calculate packet rate for status determination
        if len(STATS_HISTORY) > 1:
            prev = STATS_HISTORY[-2]
            time_diff = (latest['timestamp'] - prev['timestamp']).total_seconds()
            packet_rate = (latest['total_packets'] - prev['total_packets']) / max(time_diff, 1)
        else:
            packet_rate = 0
        
        # DDoS detection thresholds based on packet rate
        if packet_rate > 1000 or flow_count > 50:  # High packet rate or many flows
            status = "🚨 Potential DDoS Attack"
        elif packet_rate > 500 or flow_count > 25:  # Moderate packet rate
            status = "⚠️ Elevated Traffic"
        elif packet_rate > 0 or flow_count > 0:
            status = "✅ Normal Traffic"
        else:
            status = "📡 Monitoring..."
        
        # Calculate rates (using already calculated packet_rate from above)
        if len(STATS_HISTORY) > 1:
            prev = STATS_HISTORY[-2]
            time_diff = (latest['timestamp'] - prev['timestamp']).total_seconds()
            byte_rate = (latest['total_bytes'] - prev['total_bytes']) / max(time_diff, 1)
        else:
            byte_rate = 0
        
        return {
            'status': status,
            'total_flows': flow_count,
            'total_switches': len(latest['switches']),
            'last_update': latest['timestamp'].strftime('%H:%M:%S'),
            'packet_rate': max(0, packet_rate),
            'byte_rate': max(0, byte_rate)
        }

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/flow-stats')
def api_flow_stats():
    try:
        return jsonify(get_flow_stats_summary())
    except Exception as e:
        print(f"Error in flow-stats endpoint: {e}")
        return jsonify({'error': 'Failed to get flow stats'}), 500

@app.route('/api/status')
def api_status():
    try:
        return jsonify(get_current_status())
    except Exception as e:
        print(f"Error in status endpoint: {e}")
        return jsonify({'error': 'Failed to get status'}), 500

@app.route('/api/switches')
def api_switches():
    """Get current switch information with timeout and caching"""
    try:
        switches = monitor.get_all_switches()
        if switches is None:
            switches = []
        
        switch_info = monitor.get_switch_info_parallel(switches)
        
        return jsonify(switch_info)
    except Exception as e:
        print(f"Error in switches endpoint: {e}")
        return jsonify({'error': 'Failed to get switch information'}), 500

if __name__ == '__main__':
    print("Starting Enhanced DDoS Monitor...")
    print(f"Monitoring Ryu controller at: {RYU_API_BASE}")
    print("Web interface will be available at: http://localhost:5000")
    app.run(debug=True, host='0.0.0.0', port=5000)