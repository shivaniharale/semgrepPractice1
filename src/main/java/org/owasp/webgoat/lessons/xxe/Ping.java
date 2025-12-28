/*
 * SPDX-FileCopyrightText: Copyright © 2014 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.xxe;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;

import lombok.extern.slf4j.Slf4j;
import org.owasp.webgoat.container.CurrentUsername;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;

@Slf4j
public class Ping {

  @Value("${webgoat.user.directory}")
  private String webGoatHomeDirectory;

  @GetMapping
  @ResponseBody
  public String logRequest(
      @RequestHeader("User-Agent") String userAgent,
      @RequestParam(required = false) String text,
      @CurrentUsername String username) {
    String logLine = String.format("%s %s %s", "GET", userAgent, text);

    try {
          Path baseDir = Paths.get(webGoatHomeDirectory, "XXE").normalize();
          Files.createDirectories(baseDir);

          String safeUsername = username.replaceAll("[^a-zA-Z0-9_-]", "_");
          Path logPath = baseDir.resolve("log-" + safeUsername + ".txt").normalize();

          if (!logPath.startsWith(baseDir)) {
              throw new SecurityException("Path traversal attempt detected");
          }
          String safeUserAgent = userAgent.replaceAll("[\r\n]", "_");
          String safeText = text == null ? "" : text.replaceAll("[\r\n]", "_");

          String safeLogLine = String.format("GET %s %s", safeUserAgent, safeText);

          Files.writeString(
                  logPath,
                  safeLogLine + System.lineSeparator(),
                  StandardOpenOption.CREATE,
                  StandardOpenOption.APPEND
          );

    } catch (Exception e) {
          log.error("Failed to write log file securely", e);
    }


//    log.debug(logLine);
//    File logFile = new File(webGoatHomeDirectory, "/XXE/log" + username + ".txt");
//    try {
//      try (PrintWriter pw = new PrintWriter(logFile)) {
//        pw.println(logLine);
//      }
//    } catch (FileNotFoundException e) {
//      log.error("Error occurred while writing the logfile", e);
//    }
    return "";
  }
}
