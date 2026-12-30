/*
 * Crimson Authorizer - Automated Authorization Testing for OWASP ZAP.
 *
 * Renico Koen / crimsonwall.com / 2026.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.crimsonwall.crimsonauthorizer;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Calculates similarity scores between strings using various algorithms.
 *
 * <p>Supports Jaccard similarity for token-based comparison, Levenshtein distance
 * for character-level comparison, and Cosine similarity for word frequency comparison.
 */
public final class SimilarityCalculator {

    private SimilarityCalculator() {
        // Utility class
    }

    /** Maximum body length for Levenshtein comparison to prevent OOM. */
    private static final int MAX_LEVENSHTEIN_LENGTH = 8192;

    /**
     * Calculates Jaccard similarity between two strings (token-based).
     * Jaccard similarity = |intersection| / |union|
     *
     * @param s1 First string
     * @param s2 Second string
     * @return Similarity score between 0.0 and 1.0
     */
    public static double calculateJaccardSimilarity(String s1, String s2) {
        if (s1 == null || s2 == null) {
            return s1 == null && s2 == null ? 1.0 : 0.0;
        }

        if (s1.equals(s2)) {
            return 1.0;
        }

        // Tokenize by whitespace and common delimiters
        Set<String> tokens1 = tokenize(s1);
        Set<String> tokens2 = tokenize(s2);

        if (tokens1.isEmpty() && tokens2.isEmpty()) {
            return 1.0;
        }

        // Calculate intersection and union
        Set<String> intersection = new HashSet<>(tokens1);
        intersection.retainAll(tokens2);

        Set<String> union = new HashSet<>(tokens1);
        union.addAll(tokens2);

        if (union.isEmpty()) {
            return 1.0;
        }

        return (double) intersection.size() / union.size();
    }

    /**
     * Calculates normalized Levenshtein similarity between two strings.
     * Returns 1.0 for identical strings, 0.0 for completely different strings.
     *
     * @param s1 First string
     * @param s2 Second string
     * @return Similarity score between 0.0 and 1.0
     */
    public static double calculateLevenshteinSimilarity(String s1, String s2) {
        if (s1 == null || s2 == null) {
            return s1 == null && s2 == null ? 1.0 : 0.0;
        }

        if (s1.equals(s2)) {
            return 1.0;
        }

        // Truncate to prevent OOM from large bodies
        String t1 = s1.length() > MAX_LEVENSHTEIN_LENGTH ? s1.substring(0, MAX_LEVENSHTEIN_LENGTH) : s1;
        String t2 = s2.length() > MAX_LEVENSHTEIN_LENGTH ? s2.substring(0, MAX_LEVENSHTEIN_LENGTH) : s2;

        int maxLen = Math.max(t1.length(), t2.length());
        if (maxLen == 0) {
            return 1.0;
        }

        int distance = levenshteinDistance(t1, t2);
        return 1.0 - ((double) distance / maxLen);
    }

    /**
     * Calculates Cosine similarity between two strings based on word frequency.
     *
     * @param s1 First string
     * @param s2 Second string
     * @return Similarity score between 0.0 and 1.0
     */
    public static double calculateCosineSimilarity(String s1, String s2) {
        if (s1 == null || s2 == null) {
            return s1 == null && s2 == null ? 1.0 : 0.0;
        }

        if (s1.equals(s2)) {
            return 1.0;
        }

        Map<String, Integer> freq1 = getWordFrequency(s1);
        Map<String, Integer> freq2 = getWordFrequency(s2);

        if (freq1.isEmpty() && freq2.isEmpty()) {
            return 1.0;
        }

        // Calculate dot product and magnitudes
        double dotProduct = 0.0;
        double magnitude1 = 0.0;
        double magnitude2 = 0.0;

        Set<String> allWords = new HashSet<>();
        allWords.addAll(freq1.keySet());
        allWords.addAll(freq2.keySet());

        for (String word : allWords) {
            int f1 = freq1.getOrDefault(word, 0);
            int f2 = freq2.getOrDefault(word, 0);

            dotProduct += f1 * f2;
            magnitude1 += f1 * f1;
            magnitude2 += f2 * f2;
        }

        if (magnitude1 == 0.0 || magnitude2 == 0.0) {
            return 0.0;
        }

        return dotProduct / (Math.sqrt(magnitude1) * Math.sqrt(magnitude2));
    }

    /**
     * Calculates overall similarity using all three algorithms and returns the minimum score.
     * This provides the most conservative comparison for security testing — if any algorithm
     * detects significant differences, the overall score reflects that, reducing the risk of
     * false negatives in authorization bypass detection.
     *
     * @param s1 First string
     * @param s2 Second string
     * @return Minimum similarity score across all algorithms (0.0 to 1.0)
     */
    public static double calculateSimilarity(String s1, String s2) {
        double jaccard = calculateJaccardSimilarity(s1, s2);
        double levenshtein = calculateLevenshteinSimilarity(s1, s2);
        double cosine = calculateCosineSimilarity(s1, s2);

        return Math.min(jaccard, Math.min(levenshtein, cosine));
    }

    /**
     * Tokenizes a string by whitespace and common delimiters.
     */
    private static Set<String> tokenize(String s) {
        Set<String> tokens = new HashSet<>();
        if (s == null || s.isEmpty()) {
            return tokens;
        }

        // Split by whitespace, common HTML and JSON delimiters
        String[] parts = s.split("[\\s<>{}\\[\\],:\"'()]");
        for (String part : parts) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                tokens.add(trimmed.toLowerCase());
            }
        }

        return tokens;
    }

    /**
     * Calculates word frequency for cosine similarity.
     */
    private static Map<String, Integer> getWordFrequency(String s) {
        Map<String, Integer> freq = new HashMap<>();
        if (s == null || s.isEmpty()) {
            return freq;
        }

        List<String> words = new ArrayList<>();
        String[] parts = s.split("[\\s<>{}\\[\\],:\"'()]");
        for (String part : parts) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                words.add(trimmed.toLowerCase());
            }
        }

        for (String word : words) {
            freq.put(word, freq.getOrDefault(word, 0) + 1);
        }

        return freq;
    }

    /**
     * Calculates Levenshtein distance between two strings.
     */
    private static int levenshteinDistance(String s1, String s2) {
        int len1 = s1.length();
        int len2 = s2.length();

        // Swap so s1 is the shorter string for O(min(n,m)) space
        if (len1 > len2) {
            String tmp = s1; s1 = s2; s2 = tmp;
            int tmpLen = len1; len1 = len2; len2 = tmpLen;
        }

        int[] prev = new int[len1 + 1];
        int[] curr = new int[len1 + 1];

        for (int i = 0; i <= len1; i++) {
            prev[i] = i;
        }

        for (int j = 1; j <= len2; j++) {
            curr[0] = j;
            for (int i = 1; i <= len1; i++) {
                int cost = s1.charAt(i - 1) == s2.charAt(j - 1) ? 0 : 1;
                curr[i] = Math.min(
                    Math.min(prev[i] + 1, curr[i - 1] + 1),
                    prev[i - 1] + cost);
            }
            int[] swap = prev;
            prev = curr;
            curr = swap;
        }

        return prev[len1];
    }
}
