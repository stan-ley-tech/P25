export * as PublicEventManifest from "./public-event-manifest"

import { Event } from "@p25/schema/event"
import { EventManifest } from "@p25/schema/event-manifest"

export const Definitions = EventManifest.ServerDefinitions
export const Latest = Event.latest(Definitions)
