#include <array>
#include <sodium.h>
#include <stdexcept>

class User {
	private:
		std::array<uint8_t, crypto_kx_SESSIONKEYBYTES> rx{};
		std::array<uint8_t, crypto_kx_SESSIONKEYBYTES> tx{};

	public:
		void initSession(
			const std::array<uint8_t, crypto_kx_PUBLICKEYBYTES>& server_pk,
			const std::array<uint8_t, crypto_kx_SECRETKEYBYTES>& server_sk,
			const std::array<uint8_t, crypto_kx_PUBLICKEYBYTES>& client_pk
			) {
			if (crypto_kx_server_session_keys(rx.data(), tx.data(), server_pk.data(), server_sk.data(), client_pk.data()) != 0) {
				throw std::runtime_error("Подозрительный ключ клиента");
			}
		}

		~User() {
			sodium_memzero(rx.data(), rx.size());
			sodium_memzero(tx.data(), tx.size());

		}
};