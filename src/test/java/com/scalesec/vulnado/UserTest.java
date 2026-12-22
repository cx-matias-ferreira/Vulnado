package com.scalesec.vulnado;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.sql.Connection;
import java.sql.Driver;
import java.sql.DriverManager;
import java.sql.DriverPropertyInfo;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Properties;
import java.util.ArrayList;
import java.util.logging.Logger;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

/**
 * Verifies that User.fetch binds the username as a query parameter instead of
 * concatenating it into the SQL text (SQL injection).
 */
public class UserTest {

  /** Minimal JDBC driver that hands out a mocked connection. */
  public static class StubDriver implements Driver {
    static Connection connection;

    @Override
    public Connection connect(String url, Properties info) {
      return connection;
    }

    @Override
    public boolean acceptsURL(String url) {
      return true;
    }

    @Override
    public DriverPropertyInfo[] getPropertyInfo(String url, Properties info) {
      return new DriverPropertyInfo[0];
    }

    @Override
    public int getMajorVersion() {
      return 1;
    }

    @Override
    public int getMinorVersion() {
      return 0;
    }

    @Override
    public boolean jdbcCompliant() {
      return false;
    }

    @Override
    public Logger getParentLogger() {
      return Logger.getGlobal();
    }
  }

  private final List<Driver> removedDrivers = new ArrayList<>();
  private StubDriver stubDriver;
  private Connection cxn;
  private PreparedStatement ps;
  private ResultSet rs;

  @Before
  public void setUp() throws Exception {
    // Temporarily replace all registered JDBC drivers with the stub
    Enumeration<Driver> drivers = DriverManager.getDrivers();
    for (Driver d : Collections.list(drivers)) {
      DriverManager.deregisterDriver(d);
      removedDrivers.add(d);
    }
    cxn = mock(Connection.class);
    ps = mock(PreparedStatement.class);
    rs = mock(ResultSet.class);
    when(cxn.prepareStatement(anyString())).thenReturn(ps);
    when(ps.executeQuery()).thenReturn(rs);
    StubDriver.connection = cxn;
    stubDriver = new StubDriver();
    DriverManager.registerDriver(stubDriver);
  }

  @After
  public void tearDown() throws SQLException {
    DriverManager.deregisterDriver(stubDriver);
    for (Driver d : removedDrivers) {
      DriverManager.registerDriver(d);
    }
    StubDriver.connection = null;
  }

  @Test
  public void fetchBindsUsernameAsParameter() throws Exception {
    when(rs.next()).thenReturn(true);
    when(rs.getString("user_id")).thenReturn("1");
    when(rs.getString("username")).thenReturn("alice");
    when(rs.getString("password")).thenReturn("hash");

    User user = User.fetch("alice");

    assertNotNull(user);
    assertEquals("alice", user.username);
    verify(cxn).prepareStatement("select * from users where username = ? limit 1");
    verify(ps).setString(1, "alice");
    verify(ps).executeQuery();
  }

  @Test
  public void fetchDoesNotConcatenateInjectionPayloadIntoSql() throws Exception {
    when(rs.next()).thenReturn(false);
    String payload = "' OR '1'='1' --";

    User user = User.fetch(payload);

    assertNull(user);
    // SQL text is constant; the payload is only passed as a bound value
    verify(cxn).prepareStatement("select * from users where username = ? limit 1");
    verify(ps).setString(1, payload);
    // The unparameterized Statement API must not be used
    verify(cxn, never()).createStatement();
  }
}
