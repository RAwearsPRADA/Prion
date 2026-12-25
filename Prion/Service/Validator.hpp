#pragma once
#include <string>

class Validator {
	private:
		Validator() = default;
		bool isDigit(char c) const {
			return c >= '0' && c <= '9';
		}
		bool isSpecialChar(char c) const {
			return (c >= '!' && c <= '/') ||
				(c >= ':' && c <= '@') ||
				(c >= '[' && c <= '`') ||
				(c >= '{' && c <= '~');
		}

	public:
		Validator(const Validator&) = delete;
		Validator& operator=(const Validator&) = delete;

		static Validator& get() {
			static Validator instance;
			return instance;
		}

		bool validateLogin(std::string login) {
			return login.length() > 2;
		}

		bool validatePassword(std::string password) {
			bool hasNumber = false;
			bool hasSpecialChar = false;

			if (password.length() < 6)
				return false;
			for (char c : password) {
				if (isDigit(c))
					hasNumber = true;
				if (isSpecialChar(c))
					hasSpecialChar = true;

				if (hasNumber && hasSpecialChar)
					return true;
			}
			
			return false;
		}
		
};