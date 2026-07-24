// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
package iotdeviceanomalydetection;

import org.apache.flink.table.functions.AggregateFunction;
import java.util.HashMap;
import java.util.Map;

/**
 * Collects distinct non-null strings and returns them comma-separated.
 *
 * This UDAF exists because LISTAGG(DISTINCT sourceIp, ',') is not supported
 * in Flink 1.18 HOP (sliding) windows — DISTINCT aggregation fails with
 * retraction errors in that context.
 *
 * Implemented in Java rather than as a Python UDAF for performance: a Java
 * UDAF runs natively in the JVM with zero cross-process serialization
 * overhead, making it effectively as fast as a built-in aggregate function.
 *
 * Uses a POJO accumulator with Map<string,> so Flink's type
 * inference can extract MAP — no RAW types needed.
 */
public class DistinctConcat extends AggregateFunction<String, DistinctConcat.Acc> {

    /** POJO accumulator — public static class + public fields + no-arg ctor. */
    public static class Acc {
        public Map<String, Integer> items = new HashMap<>();
    }

    @Override
    public Acc createAccumulator() {
        return new Acc();
    }

    public void accumulate(Acc acc, String value) {
        if (value != null && !value.isEmpty()) {
            acc.items.put(value, 1);
        }
    }

    @Override
    public String getValue(Acc acc) {
        return acc.items.isEmpty() ? "" : String.join(",", acc.items.keySet());
    }

    public void merge(Acc acc, Iterable<Acc> others) {
        for (Acc other : others) {
            acc.items.putAll(other.items);
        }
    }

    public void resetAccumulator(Acc acc) {
        acc.items.clear();
    }
}
