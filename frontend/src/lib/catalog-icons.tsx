import type { FluentIcon } from "@fluentui/react-icons/headless"
import { ArchiveArrowBack20Regular } from "@fluentui/react-icons/headless/svg/archive-arrow-back"
import { Box20Regular } from "@fluentui/react-icons/headless/svg/box"
import { Briefcase20Regular } from "@fluentui/react-icons/headless/svg/briefcase"
import { BuildingFactory20Regular } from "@fluentui/react-icons/headless/svg/building-factory"
import { Cloud20Regular } from "@fluentui/react-icons/headless/svg/cloud"
import { Code20Regular } from "@fluentui/react-icons/headless/svg/code"
import { Cube20Regular } from "@fluentui/react-icons/headless/svg/cube"
import { Database20Regular } from "@fluentui/react-icons/headless/svg/database"
import { DocumentBulletList20Regular } from "@fluentui/react-icons/headless/svg/document-bullet-list"
import { DocumentRibbon20Regular } from "@fluentui/react-icons/headless/svg/document-ribbon"
import { DocumentSearch20Regular } from "@fluentui/react-icons/headless/svg/document-search"
import { Globe20Regular } from "@fluentui/react-icons/headless/svg/globe"
import { HardDrive20Regular } from "@fluentui/react-icons/headless/svg/hard-drive"
import { Key20Regular } from "@fluentui/react-icons/headless/svg/key"
import { Laptop20Regular } from "@fluentui/react-icons/headless/svg/laptop"
import { Layer20Regular } from "@fluentui/react-icons/headless/svg/layer"
import { LockClosedKey20Regular } from "@fluentui/react-icons/headless/svg/lock-closed-key"
import { Mail20Regular } from "@fluentui/react-icons/headless/svg/mail"
import { Organization20Regular } from "@fluentui/react-icons/headless/svg/organization"
import { People20Regular } from "@fluentui/react-icons/headless/svg/people"
import { PhoneDesktop20Regular } from "@fluentui/react-icons/headless/svg/phone-desktop"
import { Print20Regular } from "@fluentui/react-icons/headless/svg/print"
import { Pulse20Regular } from "@fluentui/react-icons/headless/svg/pulse"
import { Server20Regular } from "@fluentui/react-icons/headless/svg/server"
import { Shield20Regular } from "@fluentui/react-icons/headless/svg/shield"
import { ShieldGlobe20Regular } from "@fluentui/react-icons/headless/svg/shield-globe"
import { SplitVertical20Regular } from "@fluentui/react-icons/headless/svg/split-vertical"
import { TicketDiagonal20Regular } from "@fluentui/react-icons/headless/svg/ticket-diagonal"
import { Window20Regular } from "@fluentui/react-icons/headless/svg/window"
import { WindowConsole20Regular } from "@fluentui/react-icons/headless/svg/window-console"

/** The icons a category of the catalogue data may name (backend/app/catalog/categories.yaml; the backend's ICONS list
 *  must match – a test compares them). A fixed map: only these icons end up in the bundle. */
const CATALOG_ICONS: Record<string, FluentIcon> = {
  activity: Pulse20Regular,
  "app-window": Window20Regular,
  "archive-restore": ArchiveArrowBack20Regular,
  "brick-wall": ShieldGlobe20Regular,
  briefcase: Briefcase20Regular,
  cloud: Cloud20Regular,
  code: Code20Regular,
  container: Cube20Regular,
  database: Database20Regular,
  factory: BuildingFactory20Regular,
  "file-badge": DocumentRibbon20Regular,
  globe: Globe20Regular,
  "hard-drive": HardDrive20Regular,
  "key-round": Key20Regular,
  laptop: Laptop20Regular,
  layers: Layer20Regular,
  "lock-keyhole": LockClosedKey20Regular,
  mail: Mail20Regular,
  "monitor-smartphone": PhoneDesktop20Regular,
  network: Organization20Regular,
  package: Box20Regular,
  printer: Print20Regular,
  "scan-search": DocumentSearch20Regular,
  "scroll-text": DocumentBulletList20Regular,
  server: Server20Regular,
  shield: Shield20Regular,
  split: SplitVertical20Regular,
  terminal: WindowConsole20Regular,
  ticket: TicketDiagonal20Regular,
  users: People20Regular,
}

export function CategoryIcon({ icon, className }: { icon: string | undefined; className?: string }) {
  const Icon = (icon && CATALOG_ICONS[icon]) || Box20Regular
  return <Icon className={className} aria-hidden />
}
