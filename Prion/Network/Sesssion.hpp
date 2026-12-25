#pragma once
#include <array>
#include <sodium.h>
#include <stdexcept>
#include <vector>
#include <span>
#include <string_view>

class Session {
	private:
		std::array<uint8_t, crypto_kx_PUBLICKEYBYTES> server_pk{}, client_pk{};
		std::array<uint8_t, crypto_kx_SECRETKEYBYTES> server_sk{};

		std::array<uint8_t, crypto_kx_SESSIONKEYBYTES> rx{};
		std::array<uint8_t, crypto_kx_SESSIONKEYBYTES> tx{};
	public:

		Session() {
			crypto_kx_keypair(server_pk.data(), server_sk.data());
		}

		Session(const Session&) = delete;
		Session& operator=(const Session&) = delete;

		void startSession(
			const std::array<uint8_t, crypto_kx_PUBLICKEYBYTES>& client_pk
		) {
			if (crypto_kx_server_session_keys(rx.data(), tx.data(), server_pk.data(), server_sk.data(), client_pk.data()) != 0) {
				throw std::runtime_error("Invalid client key");
			}

			sodium_memzero(server_sk.data(), server_sk.size());
			sodium_memzero(server_pk.data(), server_pk.size());
		}

		const auto& getPublicKey() {
			return server_pk;
		}

		std::vector<uint8_t> encrypt(std::string_view text) const {
			constexpr size_t nonceLength = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
			constexpr size_t macLength = crypto_aead_xchacha20poly1305_ietf_ABYTES;

			std::vector<uint8_t> packet(text.size() + nonceLength + macLength);

			randombytes_buf(packet.data(), nonceLength);

			unsigned long long cipherLength = 0;
			crypto_aead_xchacha20poly1305_ietf_encrypt(
				packet.data() + nonceLength, &cipherLength,
				reinterpret_cast<const uint8_t*>(text.data()), text.size(),
				nullptr, 0,
				nullptr,
				packet.data(),
				tx.data()
			);

			packet.resize(nonceLength + cipherLength);
			return packet;
		}

		std::string decrypt(std::span<const uint8_t> packet) const {
			constexpr size_t nonceLength = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
			constexpr size_t macLength = crypto_aead_xchacha20poly1305_ietf_ABYTES;

			if (packet.size() < nonceLength + macLength) {
				throw std::runtime_error("Packet is too short");
			}

			const uint8_t* nonce = packet.data();
			const uint8_t* cipherText = packet.data() + nonceLength;
			const size_t cipherTextLength = packet.size() - nonceLength;

			std::string text(cipherTextLength - macLength, '\0');
			unsigned long long decryptedLength = 0;

			if (crypto_aead_xchacha20poly1305_ietf_decrypt(
				reinterpret_cast<uint8_t*>(text.data()), &decryptedLength,
				nullptr, cipherText, cipherTextLength, nullptr, 0, nonce,
				rx.data()
			) != 0) {
				throw std::runtime_error("Failed to decrypt data: corrupted data or wrong key");
			}

			text.resize(decryptedLength);
			return text;
		}

		~Session() {
			sodium_memzero(server_sk.data(), server_sk.size());
			sodium_memzero(rx.data(), rx.size());
			sodium_memzero(tx.data(), tx.size());
		}
};