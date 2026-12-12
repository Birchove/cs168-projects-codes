"""
Your awesome Distance Vector router for CS 168

Based on skeleton code by:
  MurphyMc, zhangwen0411, lab352
"""

import sim.api as api
from cs168.dv import (
    FOREVER,
    INFINITY,
    DVRouterBase,
    Ports,
    RoutePacket,
    Table,
    TableEntry,
)


class DVRouter(DVRouterBase):

    # A route should time out after this interval
    ROUTE_TTL = 15

    # -----------------------------------------------
    # At most one of these should ever be on at once
    SPLIT_HORIZON = False
    POISON_REVERSE = False
    # -----------------------------------------------

    # Determines if you send poison for expired routes
    POISON_EXPIRED = False

    # Determines if you send updates when a link comes up
    SEND_ON_LINK_UP = False

    # Determines if you send poison when a link goes down
    POISON_ON_LINK_DOWN = False

    def __init__(self):
        """
        Called when the instance is initialized.
        DO NOT remove any existing code from this method.
        However, feel free to add to it for memory purposes in the final stage!
        """
        assert not (
            self.SPLIT_HORIZON and self.POISON_REVERSE
        ), "Split horizon and poison reverse can't both be on"

        self.start_timer()  # Starts signaling the timer at correct rate.

        # Contains all current ports and their latencies.
        # See the write-up for documentation.
        self.ports = Ports()

        # This is the table that contains all current routes
        self.table = Table()
        self.table.owner = self

        ##### Begin Stage 10A #####

        # 存入上次更新后, 维护的路由表, 注意这里的键应该是(dst, port), 因为同一个dst, 给到不同port的latency可能是不同的
        # 同时要注意, 不要存入无关的expiretime, 因为这个量是一定每hop都会改变的
        # 任何时候, self中都有当前路由状态(table), 以及上一次路由状态(history)
        self.history = {}

        ##### End Stage 10A #####

    def add_static_route(self, host, port):
        """
        Adds a static route to this router's table.

        Called automatically by the framework whenever a host is connected
        to this router.

        :param host: the host.
        :param port: the port that the host is attached to.
        :returns: nothing.
        """
        # `port` should have been added to `peer_tables` by `handle_link_up`
        # when the link came up.
        assert port in self.ports.get_all_ports(), "Link should be up, but is not."

        ##### Begin Stage 1 #####
        self.table[host] = TableEntry(
            dst = host,
            port = port,
            latency = self.ports.get_latency(port),
            expire_time = FOREVER
        )
        ##### End Stage 1 #####

    def handle_data_packet(self, packet, in_port):
        """
        Called when a data packet arrives at this router.

        You may want to forward the packet, drop the packet, etc. here.

        :param packet: the packet that arrived.
        :param in_port: the port from which the packet arrived.
        :return: nothing.
        """
        
        ##### Begin Stage 2 #####

        # 数据包的传输延迟, 记录已经经历的时间
        # latency = packet.latency

        # 入站链路的延迟, 刚刚到达此处所需的延迟
        # latency = self.ports.get_latency(in_port)

        # 真正需要查找的延迟是, 当前router到目标主机的延迟
        # 因为当路由down掉, 只有这个延迟会被设置为无穷
        dst = packet.dst
        entry = self.table
        if dst not in entry: return

        latency = entry[dst].latency
        if latency >= INFINITY:
            return

        dst_port = entry[dst].port
        self.send(packet, dst_port)

        ##### End Stage 2 #####

    def send_routes(self, force=False, single_port=None):
        """
        Send route advertisements for all routes in the table.

        :param force: if True, advertises ALL routes in the table;
                      otherwise, advertises only those routes that have
                      changed since the last advertisement.
               single_port: if not None, sends updates only to that port; to
                            be used in conjunction with handle_link_up.
        :return: nothing.
        """
        
        ##### Begin Stages 3, 6, 7, 8, 10 #####
        
        # Stage10 后修改, 只进行增量式更新, 调整为: 先算值, 再整体发送与更新history

        ports = [single_port] if single_port is not None else self.ports.get_all_ports()
        for port in ports:
            for host, entry in self.table.items():

                # Rule 6A, Split Horizon, 最先判断, 因为是直接跳过规则, 不发信息, 也不涉及更新
                if self.SPLIT_HORIZON and entry.port == port:
                    continue

                # Rule 6B, 需更新history, 这里统一计算需要更新的延迟       # Rule7, Count to infinity
                if (self.POISON_REVERSE and entry.port == port) or entry.latency > INFINITY:
                    advertised_latency = INFINITY
                else:   # 正常发送的latency
                    advertised_latency = entry.latency

                # 增量更新, 或强制更新, 发送之后更新history, 代表上一次
                if force or advertised_latency != self.history.get((host, port)):  # 注意使用get, 避免新增路由时, history没有对应key
                    self.send_route(port, host, advertised_latency)
                    self.history[(host, port)] = advertised_latency

        ##### End Stages 3, 6, 7, 8, 10 #####



    def expire_routes(self):
        """
        Clears out expired routes from table.
        accordingly.
        """
        
        ##### Begin Stages 5, 9 #####

        # 注意这里的expired time 记录的是绝对时间, 不会逐个递减, 所以需要和current time 进行比较
        expired_hosts = []
        for k, v in self.table.items():
            if v.expire_time <= api.current_time():
                expired_hosts.append(k)

        for host in expired_hosts:
            entry = self.table[host]
                                    # 注意第二个条件, 保证是, 只有首次被expire, 才发送毒化信息, 这样可以保证毒化信息最终消失
            if self.POISON_EXPIRED and entry.latency < INFINITY:
                self.table[host] = TableEntry(
                           dst = host,
                           port = entry.port,
                           latency = INFINITY,
                           expire_time = api.current_time()+self.ROUTE_TTL
                       )
            else:
                self.table.pop(host)
            self.s_log(f"Route to {host} expired")

        ##### End Stages 5, 9 #####


    def handle_route_advertisement(self, route_dst, route_latency, port):
        """
        Called when the router receives a route advertisement from a neighbor.

        :param route_dst: the destination of the advertised route.
        :param route_latency: latency from the neighbor to the destination.
        :param port: the port that the advertisement arrived on.
        :return: nothing.
        """
        
        ##### Begin Stages 4, 10 #####

        # 注意路由延迟, 要加上本次传输的延迟
        new_latency = route_latency + self.ports.get_latency(port)

        # 1. 新路由, 直接更新
        if route_dst not in self.table:
            self.table[route_dst] = TableEntry(
                dst=route_dst,
                port=port,
                latency=new_latency,
                expire_time=api.current_time() + self.ROUTE_TTL,
            )
            self.send_routes(False)     # 只在更新路由后触发
            return

        # 2. rule2: update when it came from next-hop
        # 判断依据来自port: 表格中记录的port, 与当前信息来源port对比, 那么就是来自下一跳. port是唯一连接两两router的
        relevant_entry = self.table[route_dst]
                                        # 3. rule1: 对比新路由和当前最优路由的路径长度差距
        if relevant_entry.port == port or new_latency < relevant_entry.latency:
            self.table[route_dst] = TableEntry(
                dst=route_dst,
                port=port,
                latency=new_latency,
                expire_time=api.current_time() + self.ROUTE_TTL,
            )
            self.send_routes(force=False)   # 只在更新路由后触发

        ##### End Stages 4, 10 #####

    def handle_link_up(self, port, latency):
        """
        Called by the framework when a link attached to this router goes up.

        :param port: the port that the link is attached to.
        :param latency: the link latency.
        :returns: nothing.
        """
        self.ports.add_port(port, latency)

        ##### Begin Stage 10B #####
        if self.SEND_ON_LINK_UP:
            self.send_routes(single_port = port)
        ##### End Stage 10B #####

    def handle_link_down(self, port):
        """
        Called by the framework when a link attached to this router goes down.

        :param port: the port number used by the link.
        :returns: nothing.
        """
        self.ports.remove_port(port)

        ##### Begin Stage 10B #####
        port_links = [host for host, entry in self.table.items() if entry.port == port]
        # 清除对应history
        self.history = {
            (h, p): lat for (h, p), lat in self.history.items() if p != port
        }
        for host in port_links:
            if self.POISON_ON_LINK_DOWN:
                self.table[host] = TableEntry(
                    dst = host,
                    port = port,
                    latency = INFINITY,
                    expire_time = api.current_time()+self.ROUTE_TTL
                )
            else:
                self.table.pop(host)
        self.send_routes(False)

            
        ##### End Stage 10B #####

    # Feel free to add any helper methods!
