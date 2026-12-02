
package com.phishingdetector.auth;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class AuthService {

    private final AppUserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public AuthService(
            AppUserRepository userRepository,
            PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    public String register(String fullName, String email, String password) {

        if (userRepository.existsByEmail(email)) {
            throw new RuntimeException("Email is already registered.");
        }

        AppUser user = new AppUser(
            fullName,
            email,
            passwordEncoder.encode(password)
        );

        userRepository.save(user);

        return "Registration successful.";
    }

    public String login(String email, String password) {

        AppUser user = userRepository.findByEmail(email)
            .orElseThrow(() ->
                new RuntimeException("Invalid email or password.")
            );

        if (!passwordEncoder.matches(password, user.getPassword())) {
            throw new RuntimeException("Invalid email or password.");
        }

        return "Login successful.";
    }
}
