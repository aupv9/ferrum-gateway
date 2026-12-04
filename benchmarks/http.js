import execution from "k6/execution";
import http from "k6/http";
import { Counter } from "k6/metrics";

const completed = new Counter("benchmark_completed");
const successful = new Counter("benchmark_successful");
const protocolMismatch = new Counter("benchmark_protocol_mismatches");
const connecting = new Counter("benchmark_new_downstream_connections");

const baseUrl = __ENV.BENCH_URL;
const routeCount = Number(__ENV.BENCH_ROUTES);
const responseBytes = Number(__ENV.BENCH_BYTES);
const responsePath = responseBytes === 1024 ? "1k" : "1m";
const protocol = __ENV.BENCH_PROTOCOL;
const vus = Number(__ENV.BENCH_VUS);

export const options = {
  discardResponseBodies: true,
  insecureSkipTLSVerify: false,
  maxRedirects: 0,
  noConnectionReuse: __ENV.BENCH_KEEPALIVE === "off",
  summaryTrendStats: ["med", "p(95)", "p(99)"],
  scenarios: {
    request: {
      executor: "constant-arrival-rate",
      rate: Number(__ENV.BENCH_RPS),
      timeUnit: "1s",
      duration: `${__ENV.BENCH_SECONDS}s`,
      preAllocatedVUs: vus,
      maxVUs: vus,
      gracefulStop: "5s",
    },
  },
};

export default function () {
  const route = execution.scenario.iterationInTest % routeCount;
  const response = http.get(`${baseUrl}/route-${route}/${responsePath}`, {
    headers: { "Accept-Encoding": "identity" },
    tags: { name: responsePath },
    timeout: "5s",
  });
  const correctProtocol = response.proto === protocol;
  const correctResponse = response.status === 200 &&
    correctProtocol &&
    Number(response.headers["Content-Length"]) === responseBytes;
  completed.add(1);
  successful.add(correctResponse ? 1 : 0);
  protocolMismatch.add(response.status !== 0 && !correctProtocol ? 1 : 0);
  connecting.add(response.timings.connecting > 0 ? 1 : 0);
}

export function handleSummary(data) {
  return { [__ENV.BENCH_SUMMARY]: JSON.stringify(data, null, 2) };
}
