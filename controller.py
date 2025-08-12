# controller.py
# Ryu controller that loads a pretrained ML model and drops flows predicted as DDoS.
# Usage: ryu-manager controller.py ryu.app.ofctl_rest

from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
from ryu.lib import hub
from ryu.cmd import manager

# Base switch class (your SimpleSwitch13 implementation)
from switchm import SimpleSwitch13

from datetime import datetime
import logging
import os
import pandas as pd
import pickle
import joblib   # optional, if you saved model with joblib
import traceback

MODEL_PATH = "ml_model/flow_model.pkl"
PREDICT_CSV = "PredictFlowStatsfile.csv"

class SimpleMonitor13(SimpleSwitch13):
    def __init__(self, *args, **kwargs):
        super(SimpleMonitor13, self).__init__(*args, **kwargs)

        # datapath objects: dpid -> datapath
        self.datapaths = {}

        # map flow_id -> (datapath, match_dict)
        # match_dict is the raw match dict from flow stat (converted to keys acceptable by OFPMatch)
        self.flow_map = {}

        # buffer of rows collected in the current cycle (list of lists)
        self.pred_buffer = []

        # initialize CSV file (headers)
        self._initialize_prediction_file()

        # load pre-trained model
        self.flow_model = self._load_model(MODEL_PATH)

        # monitoring thread
        self.monitor_thread = hub.spawn(self._monitor)

    def _initialize_prediction_file(self):
        # writes headers; subsequent cycles will append rows and the controller maintains an in-memory buffer
        with open(PREDICT_CSV, "w") as fh:
            fh.write(
                'timestamp,datapath_id,flow_id,ip_src,tp_src,ip_dst,tp_dst,ip_proto,icmp_code,icmp_type,'
                'flow_duration_sec,flow_duration_nsec,idle_timeout,hard_timeout,flags,packet_count,byte_count,'
                'packet_count_per_second,packet_count_per_nsecond,byte_count_per_second,byte_count_per_nsecond\n'
            )

    def _load_model(self, path):
        # Try joblib then pickle
        if not os.path.exists(path):
            print(f"[ML] Model not found at {path} — continuing without model.")
            return None
        try:
            print(f"[ML] Loading model from {path} ...")
            # prefer joblib if available
            try:
                model = joblib.load(path)
            except Exception:
                with open(path, "rb") as f:
                    model = pickle.load(f)
            print("[ML] Model loaded.")
            return model
        except Exception as e:
            print(f"[ML] Failed to load model: {e}")
            traceback.print_exc()
            return None

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change_handler(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER and dp.id not in self.datapaths:
            print(f"[INFO] Switch {dp.id} connected.")
            self.datapaths[dp.id] = dp
        elif ev.state == DEAD_DISPATCHER and dp.id in self.datapaths:
            print(f"[INFO] Switch {dp.id} disconnected.")
            del self.datapaths[dp.id]

    def _monitor(self):
        # Continuous loop: request stats, wait, predict & mitigate, repeat
        while True:
            # clear buffer & flow_map for fresh cycle
            self.pred_buffer = []
            # request flow stats from all datapaths
            for dp in list(self.datapaths.values()):
                self._request_stats(dp)
            # allow stats to arrive
            hub.sleep(2)

            # once stats collected, run prediction + mitigation
            try:
                self.flow_predict_and_mitigate()
            except Exception as e:
                print(f"[ERROR] flow_predict_and_mitigate failed: {e}")
                traceback.print_exc()

            # small pause before next cycle
            hub.sleep(2)

    def _request_stats(self, dp):
        parser = dp.ofproto_parser
        req = parser.OFPFlowStatsRequest(dp)
        dp.send_msg(req)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        pass

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        timestamp = datetime.now().timestamp()
        dp = ev.msg.datapath
        body = ev.msg.body

        # 1. Filter only IPv4 flows with priority 1
        ipv4_flows = [
            f for f in body
            if f.priority == 1 and 'ipv4_src' in f.match and 'ipv4_dst' in f.match
        ]

        # 2. Compute packets/sec and sort descending
        def pkt_per_sec(stat):
            dur_sec = max(stat.duration_sec, 1)
            return stat.packet_count / dur_sec

        ipv4_flows.sort(key=pkt_per_sec, reverse=True)

        # 3. Keep top 100 most active flows
        ipv4_flows = ipv4_flows[:100]
        # print(f"[INFO] Collected {len(ipv4_flows)} IPv4 flows from switch {dp.id} at {timestamp}")

        # 4. Process selected flows into prediction buffer
        for stat in ipv4_flows:
            ip_src = stat.match['ipv4_src']
            ip_dst = stat.match['ipv4_dst']
            ip_proto = stat.match.get('ip_proto', 0)

            if ip_proto == 1:  # ICMP
                icmp_code = stat.match.get('icmpv4_code', -1)
                icmp_type = stat.match.get('icmpv4_type', -1)
                tp_src = 0
                tp_dst = 0
            else:
                icmp_code = -1
                icmp_type = -1
                tp_src = stat.match.get('tcp_src', stat.match.get('udp_src', 0))
                tp_dst = stat.match.get('tcp_dst', stat.match.get('udp_dst', 0))

            flow_id = f"{ip_src}-{tp_src}-{ip_dst}-{tp_dst}-{ip_proto}"

            dur_sec = max(stat.duration_sec, 1)
            dur_nsec = stat.duration_nsec if stat.duration_nsec else 0
            pkt_ps = stat.packet_count / dur_sec
            pkt_pns = stat.packet_count / max(dur_nsec, 1)
            byte_ps = stat.byte_count / dur_sec
            byte_pns = stat.byte_count / max(dur_nsec, 1)

            row = [
                timestamp,
                dp.id,
                flow_id,
                ip_src,
                tp_src,
                ip_dst,
                tp_dst,
                ip_proto,
                icmp_code,
                icmp_type,
                stat.duration_sec,
                stat.duration_nsec,
                stat.idle_timeout,
                stat.hard_timeout,
                stat.flags,
                stat.packet_count,
                stat.byte_count,
                pkt_ps,
                pkt_pns,
                byte_ps,
                byte_pns
            ]

            try:
                with open(PREDICT_CSV, "a") as fh:
                    fh.write(",".join(map(str, row)) + "\n")
            except Exception as e:
                print(f"[WARN] failed to append to {PREDICT_CSV}: {e}")

            self.pred_buffer.append(row)
            self.flow_map[flow_id] = (dp, self._extract_match_dict(stat.match))

        # # Called when a switch replies with flow statistics.
        # # We'll append rows to in-memory buffer and map flow_id->(datapath, match_dict)
        # timestamp = datetime.now().timestamp()
        # dp = ev.msg.datapath
        # body = ev.msg.body
        # # print(f"[INFO] Received {len(body)} flow stats from switch {dp.id} at {timestamp}")

        # for stat in [f for f in body if f.priority == 1]:
        #     # require IPv4 flows
        #     if 'ipv4_src' not in stat.match or 'ipv4_dst' not in stat.match:
        #         continue

        #     ip_src = stat.match['ipv4_src']
        #     ip_dst = stat.match['ipv4_dst']
        #     ip_proto = stat.match.get('ip_proto', 0)

        #     # transport ports / icmp
        #     if ip_proto == 1:  # ICMP
        #         icmp_code = stat.match.get('icmpv4_code', -1)
        #         icmp_type = stat.match.get('icmpv4_type', -1)
        #         tp_src = 0
        #         tp_dst = 0
        #     else:
        #         icmp_code = -1
        #         icmp_type = -1
        #         tp_src = stat.match.get('tcp_src', stat.match.get('udp_src', 0))
        #         tp_dst = stat.match.get('tcp_dst', stat.match.get('udp_dst', 0))

        #     # construct a flow id (string)
        #     flow_id = f"{ip_src}-{tp_src}-{ip_dst}-{tp_dst}-{ip_proto}"

        #     # compute rates (avoid divide-by-zero)
        #     dur_sec = max(stat.duration_sec, 1)
        #     dur_nsec = stat.duration_nsec if stat.duration_nsec else 0
        #     pkt_ps = stat.packet_count / dur_sec
        #     pkt_pns = stat.packet_count / max(dur_nsec, 1)
        #     byte_ps = stat.byte_count / dur_sec
        #     byte_pns = stat.byte_count / max(dur_nsec, 1)

        #     # append to CSV file (and buffer)
        #     row = [
        #         timestamp,
        #         dp.id,
        #         flow_id,
        #         ip_src,
        #         tp_src,
        #         ip_dst,
        #         tp_dst,
        #         ip_proto,
        #         icmp_code,
        #         icmp_type,
        #         stat.duration_sec,
        #         stat.duration_nsec,
        #         stat.idle_timeout,
        #         stat.hard_timeout,
        #         stat.flags,
        #         stat.packet_count,
        #         stat.byte_count,
        #         pkt_ps,
        #         pkt_pns,
        #         byte_ps,
        #         byte_pns
        #     ]

        #     # write to file (optional, keeps persistent logs)
        #     try:
        #         with open(PREDICT_CSV, "a") as fh:
        #             fh.write(",".join(map(str, row)) + "\n")
        #     except Exception as e:
        #         print(f"[WARN] failed to append to {PREDICT_CSV}: {e}")

        #     # append to in-memory prediction buffer
        #     self.pred_buffer.append(row)

        #     # store mapping so we can delete later
        #     # keep a copy of match fields (strip to relevant keys)
        #     match_dict = self._extract_match_dict(stat.match)
        #     self.flow_map[flow_id] = (dp, match_dict)

    def _extract_match_dict(self, match):
        """
        Convert stat.match (which is a dict) into a cleaned dict suitable for OFPMatch.
        Only include common keys: in_port, eth_type, ipv4_src, ipv4_dst, ip_proto, tcp_src, tcp_dst, udp_src, udp_dst,
        icmpv4_type, icmpv4_code
        """
        allowed = {
            'in_port', 'eth_type', 'ipv4_src', 'ipv4_dst', 'ip_proto',
            'tcp_src', 'tcp_dst', 'udp_src', 'udp_dst', 'icmpv4_type', 'icmpv4_code'
        }
        cleaned = {}
        for k, v in match.items():
            if k in allowed:
                cleaned[k] = v
        return cleaned

    def _make_ofp_match(self, dp, match_dict):
        """
        Convert match_dict into an OFPMatch instance for the datapath.
        Note: OFPMatch expects certain keyword names. We pass keywords as-is; if mismatch occurs,
        you may need to map field names to dp.ofproto_parser.OFPMatch kwargs.
        """
        parser = dp.ofproto_parser
        # some values might be strings; OFPMatch can accept ipv4_src/ipv4_dst as strings
        try:
            ofp_match = parser.OFPMatch(**match_dict)
            return ofp_match
        except Exception as e:
            # fallback: try to convert numeric fields to int
            try:
                conv = {}
                for k, v in match_dict.items():
                    if isinstance(v, str) and v.isdigit():
                        conv[k] = int(v)
                    else:
                        conv[k] = v
                return parser.OFPMatch(**conv)
            except Exception as e2:
                print(f"[WARN] Could not create OFPMatch from {match_dict}: {e2}")
                return None

    def _delete_flow(self, dp, match_dict):
        # Delete flow(s) matching match_dict on datapath dp.
        # Uses OFPFlowMod with command=OFPFC_DELETE.
        ofp = dp.ofproto
        parser = dp.ofproto_parser

        ofp_match = self._make_ofp_match(dp, match_dict)
        if ofp_match is None:
            # print(f"[WARN] cannot delete flow; could not build OFPMatch for {match_dict}")
            return

        # Build flow mod delete message
        mod = parser.OFPFlowMod(
            datapath=dp,
            command=ofp.OFPFC_DELETE,
            out_port=ofp.OFPP_ANY,
            out_group=ofp.OFPG_ANY,
            match=ofp_match
        )
        try:
            dp.send_msg(mod)
            # print(f"[MITIGATE] Sent delete for match {match_dict} on switch {dp.id}")
        except Exception as e:
            print(f"[ERROR] sending OFPFlowMod delete: {e}")

    def flow_predict_and_mitigate(self):
        """
        Convert pred_buffer to DataFrame, preprocess same as training, run model,
        then delete flows predicted as DDoS.
        """
        if not self.pred_buffer:
            # print("[PREDICT] No flow data collected this cycle.")
            return

        if self.flow_model is None:
            print("[PREDICT] No ML model loaded; skipping prediction.")
            # optionally clear buffer for next cycle
            self.pred_buffer = []
            return

        # build dataframe with same columns order as header
        cols = [
            'timestamp', 'datapath_id', 'flow_id', 'ip_src', 'tp_src', 'ip_dst', 'tp_dst',
            'ip_proto', 'icmp_code', 'icmp_type', 'flow_duration_sec', 'flow_duration_nsec',
            'idle_timeout', 'hard_timeout', 'flags', 'packet_count', 'byte_count',
            'packet_count_per_second', 'packet_count_per_nsecond', 'byte_count_per_second', 'byte_count_per_nsecond'
        ]
        df = pd.DataFrame(self.pred_buffer, columns=cols)

        # Preprocess: remove dots from IP columns (match training preprocessing)
        try:
            df['ip_src'] = df['ip_src'].astype(str).str.replace('.', '', regex=False)
            df['ip_dst'] = df['ip_dst'].astype(str).str.replace('.', '', regex=False)
            # tp_src already numeric in our rows but keep consistent
            df['tp_src'] = df['tp_src'].astype(str).str.replace('.', '', regex=False)
        except Exception as e:
            print(f"[PREDICT] Warning during preprocessing: {e}")

        # Prepare features matrix for prediction.
        # IMPORTANT: Only select the numeric columns that were used for training
        # Exclude non-numeric identifiers like 'flow_id'
        feature_columns = [
            'timestamp', 'datapath_id', 'ip_src', 'tp_src', 'ip_dst', 'tp_dst',
            'ip_proto', 'icmp_code', 'icmp_type', 'flow_duration_sec', 'flow_duration_nsec',
            'idle_timeout', 'hard_timeout', 'flags', 'packet_count', 'byte_count',
            'packet_count_per_second', 'packet_count_per_nsecond', 'byte_count_per_second', 'byte_count_per_nsecond'
        ]
        
        try:
            # Select only the feature columns and convert to numeric
            X_pred_df = df[feature_columns].apply(pd.to_numeric, errors='coerce').fillna(0)
            X_pred = X_pred_df.values
        except Exception as e:
            print(f"[PREDICT] Could not prepare feature matrix: {e}")
            traceback.print_exc()
            self.pred_buffer = []
            return

        try:
            preds = self.flow_model.predict(X_pred)
        except Exception as e:
            print(f"[PREDICT] Model prediction failed: {e}")
            traceback.print_exc()
            # Clear buffer and return
            self.pred_buffer = []
            return

        # tally and identify malicious flows
        ddos_indices = [i for i, p in enumerate(preds) if int(p) == 1]
        legit_indices = [i for i, p in enumerate(preds) if int(p) == 0]

        ddos_count = len(ddos_indices)
        legit_count = len(legit_indices)
        total = len(preds)

        print("=" * 60)
        print(f"[PREDICT] Total flows: {total} | Legit: {legit_count} | DDoS: {ddos_count}")

        # Decide result: if more DDoS flows than threshold => mitigation
        # You can tune this threshold
        if ddos_count > legit_count:
            print("[RESULT] 🚨 DDoS Traffic Detected — initiating mitigation.")
            self.mitigation = 1
            # For each malicious flow, find mapping and delete
            for idx in ddos_indices:
                try:
                    flow_id = str(df.iloc[idx]['flow_id'])
                    if flow_id in self.flow_map:
                        dp, match_dict = self.flow_map.get(flow_id)
                        if dp is not None and match_dict:
                            self._delete_flow(dp, match_dict)
                        else:
                            print(f"[MITIGATE] No datapath/match for flow {flow_id}")
                    else:
                        # If mapping not present, try to derive from DataFrame row
                        # build match from IP/proto/port fields
                        row = df.iloc[idx]
                        heuristic_match = {}
                        try:
                            ip_proto = int(row['ip_proto'])
                            heuristic_match['ip_proto'] = ip_proto
                            heuristic_match['ipv4_src'] = str(row['ip_src'])
                            heuristic_match['ipv4_dst'] = str(row['ip_dst'])
                            # depending on ip_proto, set ports
                            if ip_proto == 6:  # TCP
                                heuristic_match['tcp_src'] = int(row['tp_src'])
                                heuristic_match['tcp_dst'] = int(row['tp_dst'])
                            elif ip_proto == 17:  # UDP
                                heuristic_match['udp_src'] = int(row['tp_src'])
                                heuristic_match['udp_dst'] = int(row['tp_dst'])
                        except Exception:
                            pass
                        # Try deletion on all datapaths (best-effort)
                        for dp in self.datapaths.values():
                            self._delete_flow(dp, heuristic_match)
                except Exception as e:
                    print(f"[MITIGATE] Error deleting flow at index {idx}: {e}")
        else:
            print("[RESULT] ✅ Traffic appears normal — no mitigation.")

        print("=" * 60)

        # Clear prediction buffer and flow_map for next cycle
        self.pred_buffer = []
        self.flow_map.clear()
        # reset file (keep header)
        self._initialize_prediction_file()

# from wsgiref import simple_server
# # Silence normal HTTP request logs from the built-in WSGI server
# class QuietHandler(simple_server.WSGIRequestHandler):
#     def log_message(self, format, *args):
#         pass  # disable printing

# # Override default handler
# simple_server.WSGIRequestHandler = QuietHandler

if __name__ == "__main__":
    logging.getLogger('ryu').setLevel(logging.WARNING)
    logging.getLogger('ryu.app').setLevel(logging.WARNING)
    logging.getLogger('ryu.base').setLevel(logging.WARNING)

    manager.main(args=['controller.py', 'ryu.app.ofctl_rest'])
    # manager.main(args=['controller.py'])