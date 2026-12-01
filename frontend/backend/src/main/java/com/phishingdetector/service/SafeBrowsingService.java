
package com.phishingdetector.service;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

import org.springframework.stereotype.Service;

@Service
public class SafeBrowsingService {

    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    public boolean isThreat(String url) {

        String apiKey = System.getenv("GOOGLE_SAFE_BROWSING_API_KEY");

        if (apiKey == null || apiKey.isBlank()) {
            return false;
        }

        try {
            String encodedKey = URLEncoder.encode(
                    apiKey, StandardCharsets.UTF_8);

            String endpoint =
                    "https://safebrowsing.googleapis.com/v4/threatMatches:find?key="
                    + encodedKey;

            String safeUrl = url.replace("\\", "\\\\")
                    .replace("\"", "\\\"");

            String requestBody = """
                {
                  "client": {
                    "clientId": "cybershield",
                    "clientVersion": "1.0"
                  },
                  "threatInfo": {
                    "threatTypes": [
                      "MALWARE",
                      "SOCIAL_ENGINEERING",
                      "UNWANTED_SOFTWARE",
                      "POTENTIALLY_HARMFUL_APPLICATION"
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [
                      {"url": "%s"}
                    ]
                  }
                }
                """.formatted(safeUrl);

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(endpoint))
                    .timeout(Duration.ofSeconds(8))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(requestBody))
                    .build();

            HttpResponse<String> response = client.send(
                    request,
                    HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() == 200) {
                return response.body().contains("\"matches\"");
            }

            System.out.println(
                    "Google Safe Browsing error: " + response.statusCode());

        } catch (Exception e) {
            System.out.println(
                    "Google Safe Browsing unavailable: " + e.getMessage());
        }

        return false;
    }
}
