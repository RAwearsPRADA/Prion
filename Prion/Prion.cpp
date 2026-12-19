#include <iostream>
#include <asio.hpp>
#include <vector>
#include <cstdint>
#include <sodium.h>
#include "Network/User.hpp"


using asio::ip::tcp;

asio::awaitable<void> handleClient(tcp::socket socket) {
	try {
		User user;

		// Generation pair of keys
		std::array<uint8_t, crypto_kx_PUBLICKEYBYTES> server_pk{}, server_sk{};
		crypto_kx_keypair(server_pk.data(), server_sk.data());

		//Public key exchanging
		std::array<uint8_t, crypto_kx_PUBLICKEYBYTES> client_pk{};

		co_await asio::async_read(socket, asio::buffer(client_pk));
		co_await asio::async_write(socket, asio::buffer(server_pk));

		user.initSession(server_pk, server_sk, client_pk);

		for (;;) {
			uint32_t packetSize = 0;
			co_await asio::async_read(
				socket,
				asio::buffer(&packetSize, sizeof(packetSize)),
				asio::use_awaitable
			);

			if (packetSize == 0 || packetSize > 1024 * 1024) {
				break;
			}

			std::vector<uint8_t> payload(packetSize);
			co_await asio::async_read(
				socket,
				asio::buffer(payload),
				asio::use_awaitable
			);

			std::string message = "";
			
			for (int i = 0; i < payload.size(); i++) {
				message += payload[i];
			}

			std::cout << "[GOT]: " << message << "\n\n";

			std::vector<asio::const_buffer> response = {
				asio::buffer(&packetSize, sizeof(packetSize)),
				asio::buffer(payload)
			};

			co_await asio::async_write(socket, response, asio::use_awaitable);
		}
	}
	catch (const std::exception& error) {
		std::cerr << "[ERROR] " << error.what() << "\n\n";
	}
}

asio::awaitable<void> listener(tcp::acceptor acceptor) {
	auto executor = co_await asio::this_coro::executor;

	for (;;) {
		tcp::socket socket = co_await acceptor.async_accept(asio::use_awaitable);
		std::cout << "New connection\n\n";

		asio::co_spawn(executor, handleClient(std::move(socket)), asio::detached);
	}
}


int main() {
	if (sodium_init() < 0) {
		std::cerr << "Failed to launch sodium\n";
		return -1;
	}
	try {
		asio::io_context io_context(1);

		tcp::acceptor acceptor(io_context, { tcp::v4(), 8080 });

		asio::co_spawn(io_context, listener(std::move(acceptor)), asio::detached);

		io_context.run();
	}
	catch (std::exception& error) {
		std::cerr << "[ERROR] While launching: " << error.what() << "\n\n";
	}

	return 0;
}