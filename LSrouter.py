

from heapq import heappop, heappush
from json import dumps, loads

from packet import Packet
from router import Router


class LSrouter(Router):
    """Link state routing protocol implementation.

    Add your own class fields and initialization code (e.g. to create forwarding table
    data structures). See the `Router` base class for docstrings of the methods to
    override.
    """

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)  # Initialize base class - DO NOT REMOVE
        self.heartbeat_time = heartbeat_time
        self.last_time = 0
        self.neighbors = {}  # port -> (endpoint, cost)
        self.sequence = 0
        self.lsdb = {self.addr: (0, {})}  # router_addr -> (seq, {neighbor: cost})
        self.routes = {}  # dst_addr -> egress_port

    def handle_packet(self, port, packet):
        """Process incoming packet."""
        if packet.is_traceroute:
            egress_port = self.routes.get(packet.dst_addr)
            if egress_port is not None:
                self.send(egress_port, packet)
            return

        if packet.kind != Packet.ROUTING or port not in self.neighbors:
            return
        endpoint, _ = self.neighbors[port]
        if packet.src_addr != endpoint:
            return

        origin, sequence, entries = loads(packet.content)
        if origin == self.addr:
            return

        previous = self.lsdb.get(origin)
        if previous is not None and sequence <= previous[0]:
            return

        new_links = dict(entries)
        links_changed = previous is None or previous[1] != new_links
        self.lsdb[origin] = (sequence, new_links)

        self._flood(packet.content, exclude_port=port)
        if links_changed:
            self._recompute()

    def handle_new_link(self, port, endpoint, cost):
        """Handle new link."""
        self.neighbors[port] = (endpoint, cost)
        self._publish_local_state()
        self._sync_db_to_port(port, endpoint)

    def handle_remove_link(self, port):
        """Handle removed link."""
        if port not in self.neighbors:
            return
        self.neighbors.pop(port, None)
        self._publish_local_state()

    def handle_time(self, time_ms):
        """Handle current time."""
        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self.sequence += 1
            _, own_links = self.lsdb[self.addr]
            self.lsdb[self.addr] = (self.sequence, own_links)
            content = self._encode_lsp(self.addr, self.sequence, own_links)
            self._flood(content, exclude_port=None)

    def _encode_lsp(self, origin, sequence, links):
        return dumps((origin, sequence, list(links.items())))

    def _publish_local_state(self):
        self.sequence += 1
        own_links = {}
        for _, (endpoint, cost) in self.neighbors.items():
            if endpoint not in own_links or cost < own_links[endpoint]:
                own_links[endpoint] = cost

        self.lsdb[self.addr] = (self.sequence, own_links)
        self._recompute()
        content = self._encode_lsp(self.addr, self.sequence, own_links)
        self._flood(content, exclude_port=None)

    def _flood(self, content, exclude_port):
        for port, (endpoint, _) in self.neighbors.items():
            if port == exclude_port:
                continue
            self.send(port, Packet(Packet.ROUTING, self.addr, endpoint, content))

    def _sync_db_to_port(self, port, endpoint):
        for origin, (sequence, links) in self.lsdb.items():
            if origin == self.addr:
                continue
            content = self._encode_lsp(origin, sequence, links)
            self.send(port, Packet(Packet.ROUTING, self.addr, endpoint, content))

    def _recompute(self):
        # Ánh xạ hàng xóm trực tiếp -> cổng có (cost, port) nhỏ nhất
        direct_best = {}
        for port, (endpoint, cost) in self.neighbors.items():
            candidate = (cost, port)
            if endpoint not in direct_best or candidate < direct_best[endpoint]:
                direct_best[endpoint] = candidate

        # Dijkstra với tie-breaking nhất quán theo (tổng chi phí, cổng xuất)
        best = {self.addr: (0, -1)}
        heap = [(0, -1, self.addr)]

        while heap:
            dist, hop_port, node = heappop(heap)
            if (dist, hop_port) > best.get(node, (float("inf"), float("inf"))):
                continue

            record = self.lsdb.get(node)
            if record is None:
                continue

            for neighbor, weight in record[1].items():
                if neighbor == self.addr:
                    continue

                # Nếu neighbor là router đã có trong lsdb, xác nhận cạnh vẫn tồn tại từ cả hai phía
                neighbor_record = self.lsdb.get(neighbor)
                if neighbor_record is not None and node not in neighbor_record[1]:
                    continue

                if node == self.addr:
                    if neighbor not in direct_best:
                        continue
                    next_port = direct_best[neighbor][1]
                else:
                    next_port = hop_port

                candidate = (dist + weight, next_port)
                if neighbor not in best or candidate < best[neighbor]:
                    best[neighbor] = candidate
                    heappush(heap, (dist + weight, next_port, neighbor))

        self.routes = {
            dst: port for dst, (_, port) in best.items() if dst != self.addr
        }

    def __repr__(self):
        """Representation for debugging in the network visualizer."""
        return f"LSrouter(addr={self.addr!r}, seq={self.sequence}, routes={self.routes!r})"