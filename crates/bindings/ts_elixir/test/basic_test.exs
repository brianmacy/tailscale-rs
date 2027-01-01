defmodule Tailscale.Test do
  use ExUnit.Case, async: true

  import Tailscale.Test.Helpers,
    only: [
      check_net: 1,
      auth_key: 1,
      state_file: 1,
      connected_client: 1,
      connected_pair: 1
    ]

  @net_skip !Tailscale.Test.Helpers.enable_net_tests()

  describe "client connect" do
    setup [:check_net, :auth_key, :state_file]

    @tag skip: @net_skip
    test "connect", %{state_file: state_file, auth_key: auth_key} do
      {:ok, dev} = Tailscale.connect(state_file, auth_key: auth_key)
      IO.puts("connected!")

      {:ok, ip} = Tailscale.ipv4_addr(dev)
      IO.puts("tailnet ip: #{ip |> :inet.ntoa()}")
    end
  end

  describe "connected client" do
    setup [:connected_client]

    @tag skip: @net_skip
    test "ip4", %{ipv4: ip} do
      assert :inet.is_ipv4_address(ip)
    end

    @tag skip: @net_skip
    test "ip6", %{ipv6: ip} do
      assert :inet.is_ipv6_address(ip)
    end

    @tag skip: @net_skip
    test "udp bind", %{ts: dev, ipv4: ip} do
      {:ok, _sock} = Tailscale.Udp.bind(dev, ip, 1234)
    end

    @tag skip: @net_skip
    test "tcp listen", %{ts: dev, ipv4: ip} do
      {:ok, _sock} = Tailscale.Tcp.listen(dev, ip, 1234)
    end
  end

  describe "connected pair" do
    setup [:connected_pair]

    @tag skip: @net_skip
    test "tcp send and recv take and return binaries", %{from: from, to: to} do
      assert Tailscale.Tcp.Stream.send(from, "hello") == {:ok, 5}
      assert Tailscale.Tcp.Stream.recv(to) == {:ok, "hello"}
    end

    @tag skip: @net_skip
    test "tcp send_all sends a binary that takes several sends", %{from: from, to: to} do
      payload = String.duplicate("0123456789", 20_000)
      receiver = Task.async(fn -> receive_bytes(to, byte_size(payload), "") end)

      assert Tailscale.Tcp.Stream.send_all(from, payload) == :ok
      assert Task.await(receiver, 30_000) == payload
    end

    @tag skip: @net_skip
    test "udp send and recv take and return binaries", %{server: server, client: client} do
      {:ok, to} = Tailscale.Udp.bind(server[:ts], server[:ipv4], 1234)
      {:ok, from} = Tailscale.Udp.bind(client[:ts], client[:ipv4], 1234)

      assert Tailscale.Udp.send(from, server[:ipv4], 1234, "hello") == :ok
      assert Tailscale.Udp.recv(to) == {:ok, client[:ipv4], 1234, "hello"}
    end
  end

  defp receive_bytes(_stream, size, received) when byte_size(received) >= size, do: received

  defp receive_bytes(stream, size, received) do
    {:ok, bytes} = Tailscale.Tcp.Stream.recv(stream)
    receive_bytes(stream, size, received <> bytes)
  end
end
