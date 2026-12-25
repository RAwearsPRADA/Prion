#include <iostream>
#include <asio.hpp>
#include <vector>
#include <cstdint>
#include <sodium.h>
#include "Network/User.hpp"
#include "Network/Sesssion.hpp"
#include <nlohmann/json.hpp>
#include <sqlite3.h>
#include "Service/Database.hpp"
#include "Service/Validator.hpp"

using json = nlohmann::json;


using asio::ip::tcp;

asio::awaitable<void> handleClient(tcp::socket socket) {
	try {

		//Starting session
		Session session;

		//Public key exchanging
		std::array<uint8_t, crypto_kx_PUBLICKEYBYTES> client_pk{};
		std::array<uint8_t, crypto_kx_PUBLICKEYBYTES> server_pk = session.getPublicKey();


		co_await asio::async_read(socket, asio::buffer(client_pk));
		co_await asio::async_write(socket, asio::buffer(server_pk));


		session.startSession(client_pk);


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
			std::string message = session.decrypt(payload);
			try {
				json parsed = json::parse(message);
				std::string type = parsed.at("type");
				std::cout << parsed << "\n\n";
				
				if (type == "signup") {
					std::string login = parsed.at("login");
					std::string password = parsed.at("password");

					bool isLoginValid = Validator::get().validateLogin(login);
					bool isPasswordValid = Validator::get().validatePassword(password);

					if (!isLoginValid || !isPasswordValid) {
						break; // да-да, жёстко отбрываю соединение
					}

					DatabaseResponse dbResponse = Database::get().createUser(login, password);
					json responseJSON = {
						{ "success", dbResponse.success },
						{ "error", dbResponse.error }
					};

					std::string string = responseJSON.dump();
					std::vector<uint8_t> message = session.encrypt(string);
					uint32_t responseSize = message.size();

					std::vector<asio::const_buffer> response = {
						asio::buffer(&responseSize, sizeof(responseSize)),
						asio::buffer(message)
					};

					co_await asio::async_write(socket, response);
				}
				if (type == "signin") {
					std::string login = parsed.at("login");
					std::string password = parsed.at("password");


				}
			}
			catch (std::exception& parseError) {
				std::cerr << "Failed to parse";
				break;
			}
			
		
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