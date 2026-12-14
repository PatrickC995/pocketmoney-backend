package com.chorechallenge.pocketmoney_backend.auth;

import com.chorechallenge.pocketmoney_backend.auth.dto.SignUpRequest;
import com.chorechallenge.pocketmoney_backend.auth.dto.SignUpResponse;
import com.chorechallenge.pocketmoney_backend.family.Family;
import com.chorechallenge.pocketmoney_backend.family.FamilyRepository;
import com.chorechallenge.pocketmoney_backend.user.User;
import com.chorechallenge.pocketmoney_backend.user.UserRepository;
import com.chorechallenge.pocketmoney_backend.user.UserRole;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Locale;

@Service
public class AuthService {

    private final FamilyRepository familyRepository;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public AuthService(
            FamilyRepository familyRepository,
            UserRepository userRepository,
            PasswordEncoder passwordEncoder
    ) {
        this.familyRepository = familyRepository;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Transactional
    public SignUpResponse signUp(SignUpRequest request) {

        String email = request.email()
                .strip()
                .toLowerCase(Locale.ROOT);

        String familyName = request.familyName().strip();
        String name = request.name().strip();

        if (userRepository.existsByEmailIgnoreCase(email)) {
            throw new EmailAlreadyRegisteredException();
        }

        // Do not trim or otherwise modify the password.
        String passwordHash = passwordEncoder.encode(
                request.password()
        );

        Family family = familyRepository.save(
                new Family(familyName)
        );

        User user = new User(
                family,
                name,
                email,
                passwordHash,
                UserRole.FAMILY_OWNER
        );

        // Flush now so database constraint failures surface here.
        User savedUser = userRepository.saveAndFlush(user);

        return new SignUpResponse(
                savedUser.getId(),
                family.getId(),
                savedUser.getName(),
                savedUser.getEmail()
        );
    }
}