package com.phishingdetector.controller;

import com.phishingdetector.model.DetectionRequest;
import com.phishingdetector.model.DetectionResponse;
import com.phishingdetector.service.DetectionService;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "*")
public class DetectionController {

    private final DetectionService detectionService;

    public DetectionController(DetectionService detectionService) {
        this.detectionService = detectionService;
    }

    @GetMapping("/health")
    public String health() {
        return "Phishing Detection Backend is Running!";
    }

    @PostMapping("/analyze")
    public ResponseEntity<?> analyze(
            @RequestBody DetectionRequest request) {

        try {

            DetectionResponse response =
                    detectionService.analyze(
                            request.getType(),
                            request.getContent()
                    );

            return ResponseEntity.ok(response);

        } catch (IllegalArgumentException e) {

            return ResponseEntity
                    .badRequest()
                    .body(Map.of("error", e.getMessage()));
        }
    }
}