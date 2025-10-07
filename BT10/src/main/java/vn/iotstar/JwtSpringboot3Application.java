package vn.iotstar;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;

@SpringBootApplication
@EnableJpaRepositories
public class JwtSpringboot3Application {

    public static void main(String[] args) {
        SpringApplication.run(JwtSpringboot3Application.class, args);
        System.out.println("========================================");
        System.out.println("JWT Spring Boot 3 Application Started!");
        System.out.println("Server running on: http://localhost:8005");
        System.out.println("========================================");
        System.out.println("Available endpoints:");
        System.out.println("POST /api/auth/register - Register new user");
        System.out.println("POST /api/auth/login - Login user");
        System.out.println("GET  /api/auth/me - Get current user");
        System.out.println("GET  /api/users/me - Get current user profile");
        System.out.println("GET  /api/admin/dashboard - Admin dashboard");
        System.out.println("========================================");
    }
}
