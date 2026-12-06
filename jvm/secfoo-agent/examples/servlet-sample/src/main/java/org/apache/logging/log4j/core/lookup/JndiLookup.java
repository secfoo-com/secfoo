package org.apache.logging.log4j.core.lookup;

/**
 * Sample Log4Shell-style vulnerable class for Servlet and Spring Boot conformance checks (#74).
 */
public class JndiLookup {
    public String lookup(String key) {
        if (key == null) {
            return "";
        }
        return "jndi:" + key.length();
    }
}
