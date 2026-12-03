package org.apache.logging.log4j.core.lookup;

/**
 * Sample vulnerable lookup class matching #52 Maven notation:
 * org.apache.logging.log4j.core.lookup.JndiLookup#lookup
 */
public class JndiLookup {
    public String lookup(String key) {
        if (key == null) {
            return "";
        }
        return "resolved:" + key.length();
    }
}
