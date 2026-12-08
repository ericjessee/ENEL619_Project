from bof.layers.knx import *
from bof import BOFNetworkError, scapy_knx
from sys import argv

def basic_description_request():
    try:
        knxnet = KNXnet().connect("192.168.56.101", 3671)
        pkt = KNXPacket(type=SID.description_request,
                        ip_address=knxnet.source_address,
                        port=knxnet.source_port)
        pkt.show2()
        response, _ = knxnet.sr(pkt)
        response.show2()
    except BOFNetworkError as bne:
        pass
    finally:
        knxnet.disconnect()

def test_group_write(target_ip="192.168.56.101", src_ip="192.168.56.1", group_addr="1/0/1", value=1):
    knxnet = KNXnet().connect(target_ip, 3671)
    channel = None

    try:
        # 1. Send a description_request first so Linux binds the UDP socket to an
        #    ephemeral port, populating knxnet.source_port before CONNECT_REQUEST.
        knxnet.sr(knx_messages.description_request(knxnet))

        # 2. Build and send tunneling CONNECT_REQUEST (ports are now non-zero)
        conn_req = knx_messages.connect_request_tunneling(knxnet)
        conn_req.scapy_pkt.control_endpoint.ip_address = src_ip
        conn_req.scapy_pkt.data_endpoint.ip_address = src_ip

        conn_resp, _ = knxnet.sr(conn_req)
        conn_resp.show2()

        # 3. Extract channel and assigned KNX individual address
        response_data_block = conn_resp.scapy_pkt.connection_response_data_block
        knx_source_addr = response_data_block.connection_data.knx_individual_address
        channel = conn_resp.scapy_pkt.communication_channel_id

        # 4. Build cEMI payload and send TUNNELING_REQUEST
        cemi = knx_messages.cemi_group_write(group_addr, value, knx_source_addr)
        tun_req = knx_messages.tunneling_request(channel, 0, cemi)
        ack, _ = knxnet.sr(tun_req)

        # 5. Receive L_DATA.con confirmation from KNX Virtual and send TUNNELING_ACK
        response, _ = knxnet.receive()
        response.show2()
        knxnet.send(knx_messages.tunneling_ack(channel, response.sequence_counter))

    except BOFNetworkError as err:
        print(f"KNX error: {err}")
    finally:
        # 6. Close the tunneling channel so KNX Virtual frees the slot
        if channel is not None:
            disco_req = knx_messages.disconnect_request(knxnet, channel)
            disco_req.ip_address = src_ip
            knxnet.send(disco_req)
        knxnet.disconnect()

if __name__ == "__main__":
    if len(argv) == 4:
        INTERFACE_IP_ADDR = argv[1]
        KNX_GROUP_ADDR = argv[2]
        VALUE = argv[3]
    else:
        print("usage: python3 bof_test.py [INTERFACE_IP_ADDR], [KNX_GROUP_ADDR], [VALUE]")
        exit()
    test_group_write(target_ip = INTERFACE_IP_ADDR, group_addr=KNX_GROUP_ADDR, value=VALUE)