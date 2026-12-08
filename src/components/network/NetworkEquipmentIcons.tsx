import React from 'react';

interface IconSvgProps {
  x: number;
  y: number;
  strokeColor?: string;
}

/**
 * Recognizable Cisco-style cylindrical Router SVG icon centered around (x, y).
 */
export const CiscoRouterSvgIcon: React.FC<IconSvgProps> = ({
  x,
  y,
  strokeColor = '#34d399',
}) => (
  <g transform={`translate(${x - 22}, ${y - 18})`}>
    <ellipse
      cx="22"
      cy="10"
      rx="18"
      ry="6.5"
      fill="#0d261b"
      stroke={strokeColor}
      strokeWidth="1.7"
    />
    <path
      d="M4 10 V24 C4 27.6 12.1 30.5 22 30.5 C31.9 30.5 40 27.6 40 24 V10"
      fill="#0d261b"
      stroke={strokeColor}
      strokeWidth="1.7"
    />
    <ellipse
      cx="22"
      cy="10"
      rx="18"
      ry="6.5"
      fill="#123224"
      stroke={strokeColor}
      strokeWidth="1.5"
    />
    {/* Crossed routing arrows */}
    <path
      d="M15 8 L20 12 M20 8 L15 12 M24 8 L29 12 M29 8 L24 12"
      stroke={strokeColor}
      strokeWidth="1.35"
      strokeLinecap="round"
    />
    <path
      d="M13 21 H31 M16 18 L13 21 L16 24 M28 18 L31 21 L28 24"
      stroke={strokeColor}
      strokeWidth="1.3"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
  </g>
);

/**
 * Recognizable Layer 2 Switch SVG icon centered around (x, y).
 */
export const CiscoSwitchSvgIcon: React.FC<IconSvgProps> = ({
  x,
  y,
  strokeColor = '#34d399',
}) => (
  <g transform={`translate(${x - 22}, ${y - 14})`}>
    <rect
      x="2"
      y="3"
      width="40"
      height="22"
      rx="4"
      fill="#0f251b"
      stroke={strokeColor}
      strokeWidth="1.7"
    />
    <path
      d="M9 10 H24 M21 7.5 L24 10 L21 12.5 M35 18 H20 M23 15.5 L20 18 L23 20.5"
      stroke={strokeColor}
      strokeWidth="1.45"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
    <circle cx="8" cy="18" r="1.3" fill={strokeColor} />
    <circle cx="12.5" cy="18" r="1.3" fill={strokeColor} />
    <circle cx="31.5" cy="10" r="1.3" fill={strokeColor} />
    <circle cx="36" cy="10" r="1.3" fill={strokeColor} />
  </g>
);

/**
 * Rack/Tower Server SVG icon centered around (x, y).
 */
export const ServerSvgIcon: React.FC<IconSvgProps> = ({
  x,
  y,
  strokeColor = '#34d399',
}) => (
  <g transform={`translate(${x - 16}, ${y - 16})`}>
    <rect
      x="5"
      y="3"
      width="22"
      height="11"
      rx="2.5"
      fill="#10221b"
      stroke={strokeColor}
      strokeWidth="1.6"
    />
    <rect
      x="5"
      y="18"
      width="22"
      height="11"
      rx="2.5"
      fill="#10221b"
      stroke={strokeColor}
      strokeWidth="1.6"
    />
    <circle cx="10" cy="8.5" r="1.4" fill={strokeColor} />
    <circle cx="10" cy="23.5" r="1.4" fill={strokeColor} />
    <path
      d="M15 8.5 H23 M15 23.5 H23"
      stroke={strokeColor}
      strokeWidth="1.4"
      strokeLinecap="round"
    />
  </g>
);

/**
 * Workstation Monitor SVG icon centered around (x, y).
 */
export const WorkstationSvgIcon: React.FC<IconSvgProps> = ({
  x,
  y,
  strokeColor = '#34d399',
}) => (
  <g transform={`translate(${x - 16}, ${y - 15})`}>
    <rect
      x="3"
      y="3"
      width="26"
      height="18"
      rx="2.5"
      fill="#10201a"
      stroke={strokeColor}
      strokeWidth="1.6"
    />
    <path
      d="M12 25 H20 M16 21 V25"
      stroke={strokeColor}
      strokeWidth="1.6"
      strokeLinecap="round"
    />
    <path
      d="M8 9 H18 M8 13 H14"
      stroke={strokeColor}
      strokeWidth="1.2"
      strokeLinecap="round"
      opacity="0.7"
    />
  </g>
);

/**
 * NEXUS SOC Shield Emblem SVG icon centered around (x, y).
 */
export const NexusShieldSvgIcon: React.FC<IconSvgProps> = ({
  x,
  y,
  strokeColor = '#34d399',
}) => (
  <g transform={`translate(${x - 15}, ${y - 15})`}>
    <path
      d="M15 2.5L4.5 6.8V14.8C4.5 21.2 9 26.8 15 28.8C21 26.8 25.5 21.2 25.5 14.8V6.8L15 2.5Z"
      fill="#0d3824"
      stroke={strokeColor}
      strokeWidth="1.8"
      strokeLinejoin="round"
    />
    <path
      d="M10.8 15.2L13.7 18.1L19.5 12.3"
      stroke="#4ade80"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
  </g>
);
