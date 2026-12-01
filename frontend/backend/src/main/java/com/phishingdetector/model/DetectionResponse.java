package com.phishingdetector.model;

import java.util.List;

public class DetectionResponse {

    private String result;
    private int riskScore;
    private String riskLevel;
    private String message;
    private List<String> indicators;

    public DetectionResponse() {
    }

    public DetectionResponse(
            String result,
            int riskScore,
            String riskLevel,
            String message,
            List<String> indicators) {

        this.result = result;
        this.riskScore = riskScore;
        this.riskLevel = riskLevel;
        this.message = message;
        this.indicators = indicators;
    }

    public String getResult() {
        return result;
    }

    public void setResult(String result) {
        this.result = result;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public void setRiskScore(int riskScore) {
        this.riskScore = riskScore;
    }

    public String getRiskLevel() {
        return riskLevel;
    }

    public void setRiskLevel(String riskLevel) {
        this.riskLevel = riskLevel;
    }

    public String getMessage() {
        return message;
    }

    public void setMessage(String message) {
        this.message = message;
    }

    public List<String> getIndicators() {
        return indicators;
    }

    public void setIndicators(List<String> indicators) {
        this.indicators = indicators;
    }
}