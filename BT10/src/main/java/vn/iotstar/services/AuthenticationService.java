package vn.iotstar.services;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import vn.iotstar.entity.User;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.repository.UserRepository;

import java.util.Optional;

@Service
public class AuthenticationService {
    
    @Autowired
    private UserRepository userRepository;
    
    @Autowired
    private PasswordEncoder passwordEncoder;
    
    @Autowired
    private JwtService jwtService;
    
    @Autowired
    private AuthenticationManager authenticationManager;
    
    /**
     * Register a new user
     * @param registerUserModel the registration model
     * @return LoginResponse with JWT token
     * @throws IllegalArgumentException if user already exists or passwords don't match
     */
    public LoginResponse register(RegisterUserModel registerUserModel) {
        // Validate password confirmation
        if (!registerUserModel.getPassword().equals(registerUserModel.getConfirmPassword())) {
            throw new IllegalArgumentException("Passwords do not match");
        }
        
        // Check if username already exists
        if (userRepository.existsByUsername(registerUserModel.getUsername())) {
            throw new IllegalArgumentException("Username already exists");
        }
        
        // Check if email already exists
        if (userRepository.existsByEmail(registerUserModel.getEmail())) {
            throw new IllegalArgumentException("Email already exists");
        }
        
        // Create new user
        User user = new User();
        user.setUsername(registerUserModel.getUsername());
        user.setEmail(registerUserModel.getEmail());
        user.setPassword(passwordEncoder.encode(registerUserModel.getPassword()));
        user.setRole(registerUserModel.getRole());
        
        // Save user to database
        User savedUser = userRepository.save(user);
        
        // Generate JWT token
        String token = jwtService.generateToken(savedUser);
        
        // Return login response
        return new LoginResponse(
                token,
                savedUser.getId(),
                savedUser.getUsername(),
                savedUser.getEmail(),
                savedUser.getRole()
        );
    }
    
    /**
     * Authenticate user and generate JWT token
     * @param loginUserModel the login model
     * @return LoginResponse with JWT token
     * @throws BadCredentialsException if authentication fails
     */
    public LoginResponse login(LoginUserModel loginUserModel) {
        try {
            // Authenticate user
            Authentication authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            loginUserModel.getUsername(),
                            loginUserModel.getPassword()
                    )
            );
            
            // Get user from database
            User user = userRepository.findByUsername(loginUserModel.getUsername())
                    .orElseThrow(() -> new BadCredentialsException("User not found"));
            
            // Check if user is enabled
            if (!user.isEnabled()) {
                throw new BadCredentialsException("User account is disabled");
            }
            
            // Generate JWT token
            String token = jwtService.generateToken(user);
            
            // Return login response
            return new LoginResponse(
                    token,
                    user.getId(),
                    user.getUsername(),
                    user.getEmail(),
                    user.getRole()
            );
            
        } catch (AuthenticationException e) {
            throw new BadCredentialsException("Invalid username or password");
        }
    }
    
    /**
     * Get user by username
     * @param username the username
     * @return User entity
     * @throws IllegalArgumentException if user not found
     */
    public User getUserByUsername(String username) {
        return userRepository.findByUsername(username)
                .orElseThrow(() -> new IllegalArgumentException("User not found"));
    }
    
    /**
     * Get user by ID
     * @param id the user ID
     * @return User entity
     * @throws IllegalArgumentException if user not found
     */
    public User getUserById(Long id) {
        return userRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("User not found"));
    }
    
    /**
     * Check if username exists
     * @param username the username to check
     * @return true if exists, false otherwise
     */
    public boolean usernameExists(String username) {
        return userRepository.existsByUsername(username);
    }
    
    /**
     * Check if email exists
     * @param email the email to check
     * @return true if exists, false otherwise
     */
    public boolean emailExists(String email) {
        return userRepository.existsByEmail(email);
    }
}
