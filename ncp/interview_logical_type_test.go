package ncp_test

import (
	"context"
	"testing"

	"github.com/jfriend/zncp/internal/fakencp"
	"github.com/jfriend/zncp/zdo"
)

func TestInterviewLogicalTypeRouterAndEndDevice(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()

	router := fakencp.DefaultPureRouter()
	fake.AddDevice(router)
	rec, err := h.Interview(ctx, router.EUI64)
	if err != nil {
		t.Fatal(err)
	}
	if rec.LogicalType != zdo.LogicalTypeRouter {
		t.Fatalf("pure router LogicalType = %q, want router", rec.LogicalType)
	}
	got, ok := h.Catalog.Get(router.EUI64)
	if !ok || got.LogicalType != zdo.LogicalTypeRouter {
		t.Fatalf("catalog router %+v ok=%v", got, ok)
	}

	sensor := fakencp.DefaultSensor()
	fake.AddDevice(sensor)
	rec, err = h.Interview(ctx, sensor.EUI64)
	if err != nil {
		t.Fatal(err)
	}
	if rec.LogicalType != zdo.LogicalTypeEndDevice {
		t.Fatalf("sensor LogicalType = %q, want end_device", rec.LogicalType)
	}

	// A routing smart plug declares LogicalType "router" via its
	// NodeType-derived descriptor as well.
	plug := fakencp.DefaultPlug()
	fake.AddDevice(plug)
	rec, err = h.Interview(ctx, plug.EUI64)
	if err != nil {
		t.Fatal(err)
	}
	if rec.LogicalType != zdo.LogicalTypeRouter {
		t.Fatalf("plug LogicalType = %q, want router", rec.LogicalType)
	}
}

func TestInterviewNodeDescTimeoutFallsBackAndPreserves(t *testing.T) {
	h, fake := formHost(t)
	ctx := context.Background()

	// Sleepy device that never answers Node_Desc_req: interview must
	// succeed with LogicalType "" (the 3s host timeout bounds the wait).
	sensor := fakencp.DefaultSensor()
	sensor.NoNodeDesc = true
	fake.AddDevice(sensor)
	rec, err := h.Interview(ctx, sensor.EUI64)
	if err != nil {
		t.Fatal(err)
	}
	if rec.LogicalType != "" {
		t.Fatalf("sleepy LogicalType = %q, want empty", rec.LogicalType)
	}

	// Once known, a later failing re-interview keeps the stored value.
	router := fakencp.DefaultPureRouter()
	fake.AddDevice(router)
	rec, err = h.Interview(ctx, router.EUI64)
	if err != nil {
		t.Fatal(err)
	}
	if rec.LogicalType != zdo.LogicalTypeRouter {
		t.Fatalf("router LogicalType = %q", rec.LogicalType)
	}
	router.NoNodeDesc = true
	fake.AddDevice(router)
	rec, err = h.Interview(ctx, router.EUI64)
	if err != nil {
		t.Fatal(err)
	}
	if rec.LogicalType != zdo.LogicalTypeRouter {
		t.Fatalf("re-interview LogicalType = %q, want preserved router", rec.LogicalType)
	}
}
