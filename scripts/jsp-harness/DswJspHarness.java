import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintWriter;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLClassLoader;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import javax.servlet.ReadListener;
import javax.servlet.ServletInputStream;
import javax.servlet.ServletOutputStream;
import javax.servlet.WriteListener;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;

/**
 * JSP 隧道端点的 Java Servlet API 语义夹具（非 Tomcat）。
 *
 * 用法：java -cp <servlet-api.jar> DswJspHarness.java <endpoint.jsp> <port>
 * 将 JSP 指令/声明/脚本片段转换为普通 Java 类，通过动态代理实现
 * HttpServletRequest / HttpServletResponse 最小子集并用 JDK HttpServer 暴露 HTTP。
 */
public class DswJspHarness {
    static class OutStream extends ServletOutputStream {
        final ByteArrayOutputStream buf = new ByteArrayOutputStream();

        @Override
        public void write(int b) {
            buf.write(b);
        }

        @Override
        public void write(byte[] b, int off, int len) {
            buf.write(b, off, len);
        }

        @Override
        public boolean isReady() {
            return true;
        }

        @Override
        public void setWriteListener(WriteListener listener) {
        }
    }

    static class BodyStream extends ServletInputStream {
        final ByteArrayInputStream in;

        BodyStream(byte[] body) {
            this.in = new ByteArrayInputStream(body);
        }

        @Override
        public int read() {
            return in.read();
        }

        @Override
        public int read(byte[] b, int off, int len) {
            return in.read(b, off, len);
        }

        @Override
        public boolean isFinished() {
            return in.available() == 0;
        }

        @Override
        public boolean isReady() {
            return true;
        }

        @Override
        public void setReadListener(ReadListener listener) {
        }
    }

    static class ResponseState {
        int status = 200;
        final LinkedHashMap<String, String> headers = new LinkedHashMap<>();
        final OutStream out = new OutStream();

        void setHeader(String name, String value) {
            headers.put(name, value == null ? "" : value);
        }

        void addHeader(String name, String value) {
            String existing = headers.get(name);
            if (existing == null || existing.isEmpty()) {
                headers.put(name, value == null ? "" : value);
            } else {
                headers.put(name, existing + ", " + (value == null ? "" : value));
            }
        }
    }

    static Object defaultValue(Class<?> type) {
        if (type == boolean.class) return false;
        if (type == byte.class) return (byte) 0;
        if (type == short.class) return (short) 0;
        if (type == int.class) return 0;
        if (type == long.class) return 0L;
        if (type == float.class) return 0.0f;
        if (type == double.class) return 0.0d;
        if (type == char.class) return '\0';
        return null;
    }

    static String firstHeader(Map<String, List<String>> headers, String name) {
        List<String> values = headers.get(name);
        return values == null || values.isEmpty() ? null : values.get(0);
    }

    static Map<String, String> parseQuery(String query) {
        Map<String, String> params = new LinkedHashMap<>();
        if (query == null || query.isEmpty()) return params;
        for (String pair : query.split("&")) {
            if (pair.isEmpty()) continue;
            int idx = pair.indexOf('=');
            String key = idx >= 0 ? pair.substring(0, idx) : pair;
            String value = idx >= 0 ? pair.substring(idx + 1) : "";
            try {
                key = URLDecoder.decode(key, "UTF-8");
                value = URLDecoder.decode(value, "UTF-8");
            } catch (Exception ignored) {
            }
            if (!params.containsKey(key)) params.put(key, value);
        }
        return params;
    }

    static HttpServletRequest requestProxy(String method, String uri, String query,
            Map<String, List<String>> headers, Map<String, String> params, byte[] body) {
        InvocationHandler handler = (proxy, m, args) -> {
            switch (m.getName()) {
                case "getMethod": return method;
                case "getRequestURI": return uri;
                case "getQueryString": return query;
                case "getHeader": return firstHeader(headers, (String) args[0]);
                case "getContentType": return firstHeader(headers, "content-type");
                case "getParameter": return params.get((String) args[0]);
                case "getInputStream": return new BodyStream(body);
                default: return defaultValue(m.getReturnType());
            }
        };
        return (HttpServletRequest) Proxy.newProxyInstance(
                DswJspHarness.class.getClassLoader(),
                new Class<?>[]{HttpServletRequest.class}, handler);
    }

    static HttpServletResponse responseProxy(ResponseState state) {
        InvocationHandler handler = (proxy, m, args) -> {
            switch (m.getName()) {
                case "setStatus": state.status = (Integer) args[0]; return null;
                case "setContentType": state.setHeader("Content-Type", (String) args[0]); return null;
                case "setHeader": state.setHeader((String) args[0], String.valueOf(args[1])); return null;
                case "addHeader": state.addHeader((String) args[0], String.valueOf(args[1])); return null;
                case "getOutputStream": return state.out;
                case "setCharacterEncoding": return null;
                default: return defaultValue(m.getReturnType());
            }
        };
        return (HttpServletResponse) Proxy.newProxyInstance(
                DswJspHarness.class.getClassLoader(),
                new Class<?>[]{HttpServletResponse.class}, handler);
    }

    static String transformJsp(String jsp) throws Exception {
        int directiveStart = jsp.indexOf("<%@");
        int directiveEnd = jsp.indexOf("%>", directiveStart);
        if (directiveStart != 0 || directiveEnd < 0) throw new Exception("missing page directive");
        String directive = jsp.substring(directiveStart, directiveEnd);
        StringBuilder imports = new StringBuilder();
        int importIdx = directive.indexOf("import=\"");
        if (importIdx >= 0) {
            int importEnd = directive.indexOf('"', importIdx + 8);
            if (importEnd > importIdx) {
                for (String item : directive.substring(importIdx + 8, importEnd).split(",")) {
                    String trimmed = item.trim();
                    if (!trimmed.isEmpty()) imports.append("import ").append(trimmed).append(";\n");
                }
            }
        }
        int declStart = jsp.indexOf("<%!", directiveEnd + 2);
        int declEnd = jsp.indexOf("%>", declStart);
        int scriptStart = jsp.indexOf("<%", declEnd + 2);
        int scriptEnd = jsp.indexOf("%>", scriptStart);
        if (declStart < 0 || declEnd < 0 || scriptStart < 0 || scriptEnd < 0) {
            throw new Exception("unsupported jsp structure");
        }
        String declarations = jsp.substring(declStart + 3, declEnd);
        String scriptlet = jsp.substring(scriptStart + 2, scriptEnd);
        StringBuilder src = new StringBuilder();
        src.append(imports);
        src.append("import javax.servlet.*;\nimport javax.servlet.http.*;\n");
        src.append("public class DswJspGenerated {\n");
        src.append(declarations).append("\n");
        src.append("public void service(HttpServletRequest request, HttpServletResponse response, java.io.PrintWriter out) throws Exception {\n");
        src.append("try {\n").append(scriptlet).append("\n} finally { out.flush(); }\n}\n}\n");
        return src.toString();
    }

    static class Endpoint {
        final Object instance;
        final Method service;

        Endpoint(Path jspPath) throws Exception {
            String jsp = new String(Files.readAllBytes(jspPath), StandardCharsets.UTF_8);
            String source = transformJsp(jsp);
            Path work = Files.createTempDirectory("dsw-jsp-gen-");
            Path src = work.resolve("DswJspGenerated.java");
            Files.write(src, source.getBytes(StandardCharsets.UTF_8));
            JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
            if (compiler == null) throw new Exception("JDK compiler unavailable");
            int rc = compiler.run(null, null, null, "-cp", System.getProperty("java.class.path"),
                    "-d", work.toString(), src.toString());
            if (rc != 0) throw new Exception("JSP translation compile failed: " + src);
            URLClassLoader loader = new URLClassLoader(new java.net.URL[]{work.toUri().toURL()},
                    DswJspHarness.class.getClassLoader());
            Class<?> cls = loader.loadClass("DswJspGenerated");
            this.instance = cls.getDeclaredConstructor().newInstance();
            this.service = cls.getMethod("service", HttpServletRequest.class,
                    HttpServletResponse.class, PrintWriter.class);
        }

        void handle(String method, String uri, String query, Map<String, List<String>> headers,
                Map<String, String> params, byte[] body, ResponseState state) throws Exception {
            HttpServletRequest request = requestProxy(method, uri, query, headers, params, body);
            HttpServletResponse response = responseProxy(state);
            PrintWriter out = new PrintWriter(state.out, true, StandardCharsets.UTF_8);
            try {
                service.invoke(instance, request, response, out);
            } catch (java.lang.reflect.InvocationTargetException error) {
                Throwable cause = error.getCause();
                if (cause instanceof Exception) throw (Exception) cause;
                throw new Exception(cause);
            } finally {
                out.flush();
            }
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("usage: DswJspHarness <endpoint.jsp> <port>");
            System.exit(2);
        }
        Endpoint endpoint = new Endpoint(Paths.get(args[0]));
        int port = Integer.parseInt(args[1]);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.createContext("/", (HttpExchange exchange) -> {
            ResponseState state = new ResponseState();
            try {
                URI uri = exchange.getRequestURI();
                String path = uri.getRawPath();
                if (path == null || path.isEmpty()) path = "/";
                String query = uri.getRawQuery();
                Map<String, List<String>> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
                for (Map.Entry<String, List<String>> entry : exchange.getRequestHeaders().entrySet()) {
                    headers.put(entry.getKey(), new ArrayList<>(entry.getValue()));
                }
                byte[] body = exchange.getRequestBody().readAllBytes();
                endpoint.handle(exchange.getRequestMethod(), path, query, headers,
                        parseQuery(query), body, state);
            } catch (Throwable error) {
                state.status = 500;
                state.out.buf.reset();
                try {
                    state.out.write(("HARNESS_ERROR: " + error).getBytes(StandardCharsets.UTF_8));
                } catch (Exception ignored) {
                }
            } finally {
                try {
                    for (Map.Entry<String, String> entry : state.headers.entrySet()) {
                        exchange.getResponseHeaders().add(entry.getKey(), entry.getValue());
                    }
                    byte[] output = state.out.buf.toByteArray();
                    exchange.sendResponseHeaders(state.status, output.length == 0 ? -1 : output.length);
                    if (output.length > 0) {
                        try (java.io.OutputStream os = exchange.getResponseBody()) {
                            os.write(output);
                        }
                    }
                } catch (Exception ignored) {
                }
                exchange.close();
            }
        });
        server.start();
    }
}
