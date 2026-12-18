package osint

// Geolocation for the OSINT world map. Two tiers, both opt-in from the UI:
//
//   1. Country-centroid (DEFAULT, ZERO egress) — CountryCentroid maps a country
//      name or ISO-3166 alpha-2 code (whatever a scan already captured in
//      Host.Country) to that country's centroid lat/lon. No network, no per-IP
//      lookup — every host in a country stacks on one marker. Coordinates are a
//      public-domain canonical country-centroid table (Google DSPL sample).
//
//   2. Precise per-IP (OPT-IN, egress) — GeoLocateBatch resolves individual IPs
//      to lat/lon/city via ip-api.com's keyless batch endpoint (max 100 IPs per
//      request, documented free-tier rate limit ~15 req/min). This is a direct
//      phone-home from the operator host, so the caller gates it behind an
//      explicit toggle, exactly like the rest of pkg/osint.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// LatLon is a WGS-84 coordinate pair.
type LatLon struct {
	Lat float64 `json:"lat"`
	Lon float64 `json:"lon"`
}

// countryCentroids maps lowercased country name AND ISO alpha-2 code to a
// centroid. Generated from the public-domain Google DSPL canonical countries
// table; provider name variants (USA/UK/Russia/…) aliased to their code.
var countryCentroids = map[string]LatLon{
	"ad":                                {42.55, 1.6},
	"ae":                                {23.42, 53.85},
	"af":                                {33.94, 67.71},
	"afghanistan":                       {33.94, 67.71},
	"ag":                                {17.06, -61.8},
	"ai":                                {18.22, -63.07},
	"al":                                {41.15, 20.17},
	"albania":                           {41.15, 20.17},
	"algeria":                           {28.03, 1.66},
	"am":                                {40.07, 45.04},
	"american samoa":                    {-14.27, -170.13},
	"an":                                {12.23, -69.06},
	"andorra":                           {42.55, 1.6},
	"angola":                            {-11.2, 17.87},
	"anguilla":                          {18.22, -63.07},
	"antarctica":                        {-75.25, -0.07},
	"antigua and barbuda":               {17.06, -61.8},
	"ao":                                {-11.2, 17.87},
	"aq":                                {-75.25, -0.07},
	"ar":                                {-38.42, -63.62},
	"argentina":                         {-38.42, -63.62},
	"armenia":                           {40.07, 45.04},
	"aruba":                             {12.52, -69.97},
	"as":                                {-14.27, -170.13},
	"at":                                {47.52, 14.55},
	"au":                                {-25.27, 133.78},
	"australia":                         {-25.27, 133.78},
	"austria":                           {47.52, 14.55},
	"aw":                                {12.52, -69.97},
	"az":                                {40.14, 47.58},
	"azerbaijan":                        {40.14, 47.58},
	"ba":                                {43.92, 17.68},
	"bahamas":                           {25.03, -77.4},
	"bahrain":                           {25.93, 50.64},
	"bangladesh":                        {23.68, 90.36},
	"barbados":                          {13.19, -59.54},
	"bb":                                {13.19, -59.54},
	"bd":                                {23.68, 90.36},
	"be":                                {50.5, 4.47},
	"belarus":                           {53.71, 27.95},
	"belgium":                           {50.5, 4.47},
	"belize":                            {17.19, -88.5},
	"benin":                             {9.31, 2.32},
	"bermuda":                           {32.32, -64.76},
	"bf":                                {12.24, -1.56},
	"bg":                                {42.73, 25.49},
	"bh":                                {25.93, 50.64},
	"bhutan":                            {27.51, 90.43},
	"bi":                                {-3.37, 29.92},
	"bj":                                {9.31, 2.32},
	"bm":                                {32.32, -64.76},
	"bn":                                {4.54, 114.73},
	"bo":                                {-16.29, -63.59},
	"bolivia":                           {-16.29, -63.59},
	"bosnia and herzegovina":            {43.92, 17.68},
	"botswana":                          {-22.33, 24.68},
	"bouvet island":                     {-54.42, 3.41},
	"br":                                {-14.24, -51.93},
	"brazil":                            {-14.24, -51.93},
	"british indian ocean territory":    {-6.34, 71.88},
	"british virgin islands":            {18.42, -64.64},
	"brunei":                            {4.54, 114.73},
	"bs":                                {25.03, -77.4},
	"bt":                                {27.51, 90.43},
	"bulgaria":                          {42.73, 25.49},
	"burkina faso":                      {12.24, -1.56},
	"burundi":                           {-3.37, 29.92},
	"bv":                                {-54.42, 3.41},
	"bw":                                {-22.33, 24.68},
	"by":                                {53.71, 27.95},
	"bz":                                {17.19, -88.5},
	"ca":                                {56.13, -106.35},
	"cambodia":                          {12.57, 104.99},
	"cameroon":                          {7.37, 12.35},
	"canada":                            {56.13, -106.35},
	"cape verde":                        {16.0, -24.01},
	"cayman islands":                    {19.51, -80.57},
	"cc":                                {-12.16, 96.87},
	"cd":                                {-4.04, 21.76},
	"central african republic":          {6.61, 20.94},
	"cf":                                {6.61, 20.94},
	"cg":                                {-0.23, 15.83},
	"ch":                                {46.82, 8.23},
	"chad":                              {15.45, 18.73},
	"chile":                             {-35.68, -71.54},
	"china":                             {35.86, 104.2},
	"christmas island":                  {-10.45, 105.69},
	"ci":                                {7.54, -5.55},
	"ck":                                {-21.24, -159.78},
	"cl":                                {-35.68, -71.54},
	"cm":                                {7.37, 12.35},
	"cn":                                {35.86, 104.2},
	"co":                                {4.57, -74.3},
	"cocos [keeling] islands":           {-12.16, 96.87},
	"colombia":                          {4.57, -74.3},
	"comoros":                           {-11.88, 43.87},
	"congo [drc]":                       {-4.04, 21.76},
	"congo [republic]":                  {-0.23, 15.83},
	"cook islands":                      {-21.24, -159.78},
	"costa rica":                        {9.75, -83.75},
	"cr":                                {9.75, -83.75},
	"croatia":                           {45.1, 15.2},
	"cu":                                {21.52, -77.78},
	"cuba":                              {21.52, -77.78},
	"cv":                                {16.0, -24.01},
	"cx":                                {-10.45, 105.69},
	"cy":                                {35.13, 33.43},
	"cyprus":                            {35.13, 33.43},
	"cz":                                {49.82, 15.47},
	"czech republic":                    {49.82, 15.47},
	"czechia":                           {49.82, 15.47},
	"côte d'ivoire":                     {7.54, -5.55},
	"de":                                {51.17, 10.45},
	"democratic republic of the congo":  {-4.04, 21.76},
	"denmark":                           {56.26, 9.5},
	"dj":                                {11.83, 42.59},
	"djibouti":                          {11.83, 42.59},
	"dk":                                {56.26, 9.5},
	"dm":                                {15.41, -61.37},
	"do":                                {18.74, -70.16},
	"dominica":                          {15.41, -61.37},
	"dominican republic":                {18.74, -70.16},
	"dz":                                {28.03, 1.66},
	"ec":                                {-1.83, -78.18},
	"ecuador":                           {-1.83, -78.18},
	"ee":                                {58.6, 25.01},
	"eg":                                {26.82, 30.8},
	"egypt":                             {26.82, 30.8},
	"eh":                                {24.22, -12.89},
	"el salvador":                       {13.79, -88.9},
	"england":                           {55.38, -3.44},
	"equatorial guinea":                 {1.65, 10.27},
	"er":                                {15.18, 39.78},
	"eritrea":                           {15.18, 39.78},
	"es":                                {40.46, -3.75},
	"estonia":                           {58.6, 25.01},
	"eswatini":                          {-26.52, 31.47},
	"et":                                {9.14, 40.49},
	"ethiopia":                          {9.14, 40.49},
	"falkland islands [islas malvinas]": {-51.8, -59.52},
	"faroe islands":                     {61.89, -6.91},
	"fi":                                {61.92, 25.75},
	"fiji":                              {-16.58, 179.41},
	"finland":                           {61.92, 25.75},
	"fj":                                {-16.58, 179.41},
	"fk":                                {-51.8, -59.52},
	"fm":                                {7.43, 150.55},
	"fo":                                {61.89, -6.91},
	"fr":                                {46.23, 2.21},
	"france":                            {46.23, 2.21},
	"french guiana":                     {3.93, -53.13},
	"french polynesia":                  {-17.68, -149.41},
	"french southern territories":       {-49.28, 69.35},
	"ga":                                {-0.8, 11.61},
	"gabon":                             {-0.8, 11.61},
	"gambia":                            {13.44, -15.31},
	"gaza strip":                        {31.35, 34.31},
	"gb":                                {55.38, -3.44},
	"gd":                                {12.26, -61.6},
	"ge":                                {42.32, 43.36},
	"georgia":                           {42.32, 43.36},
	"germany":                           {51.17, 10.45},
	"gf":                                {3.93, -53.13},
	"gg":                                {49.47, -2.59},
	"gh":                                {7.95, -1.02},
	"ghana":                             {7.95, -1.02},
	"gi":                                {36.14, -5.35},
	"gibraltar":                         {36.14, -5.35},
	"gl":                                {71.71, -42.6},
	"gm":                                {13.44, -15.31},
	"gn":                                {9.95, -9.7},
	"gp":                                {17.0, -62.07},
	"gq":                                {1.65, 10.27},
	"gr":                                {39.07, 21.82},
	"great britain":                     {55.38, -3.44},
	"greece":                            {39.07, 21.82},
	"greenland":                         {71.71, -42.6},
	"grenada":                           {12.26, -61.6},
	"gs":                                {-54.43, -36.59},
	"gt":                                {15.78, -90.23},
	"gu":                                {13.44, 144.79},
	"guadeloupe":                        {17.0, -62.07},
	"guam":                              {13.44, 144.79},
	"guatemala":                         {15.78, -90.23},
	"guernsey":                          {49.47, -2.59},
	"guinea":                            {9.95, -9.7},
	"guinea-bissau":                     {11.8, -15.18},
	"guyana":                            {4.86, -58.93},
	"gw":                                {11.8, -15.18},
	"gy":                                {4.86, -58.93},
	"gz":                                {31.35, 34.31},
	"haiti":                             {18.97, -72.29},
	"heard island and mcdonald islands": {-53.08, 73.5},
	"hk":                                {22.4, 114.11},
	"hm":                                {-53.08, 73.5},
	"hn":                                {15.2, -86.24},
	"holland":                           {52.13, 5.29},
	"honduras":                          {15.2, -86.24},
	"hong kong":                         {22.4, 114.11},
	"hr":                                {45.1, 15.2},
	"ht":                                {18.97, -72.29},
	"hu":                                {47.16, 19.5},
	"hungary":                           {47.16, 19.5},
	"iceland":                           {64.96, -19.02},
	"id":                                {-0.79, 113.92},
	"ie":                                {53.41, -8.24},
	"il":                                {31.05, 34.85},
	"im":                                {54.24, -4.55},
	"in":                                {20.59, 78.96},
	"india":                             {20.59, 78.96},
	"indonesia":                         {-0.79, 113.92},
	"io":                                {-6.34, 71.88},
	"iq":                                {33.22, 43.68},
	"ir":                                {32.43, 53.69},
	"iran":                              {32.43, 53.69},
	"iraq":                              {33.22, 43.68},
	"ireland":                           {53.41, -8.24},
	"is":                                {64.96, -19.02},
	"isle of man":                       {54.24, -4.55},
	"israel":                            {31.05, 34.85},
	"it":                                {41.87, 12.57},
	"italy":                             {41.87, 12.57},
	"ivory coast":                       {7.54, -5.55},
	"jamaica":                           {18.11, -77.3},
	"japan":                             {36.2, 138.25},
	"je":                                {49.21, -2.13},
	"jersey":                            {49.21, -2.13},
	"jm":                                {18.11, -77.3},
	"jo":                                {30.59, 36.24},
	"jordan":                            {30.59, 36.24},
	"jp":                                {36.2, 138.25},
	"kazakhstan":                        {48.02, 66.92},
	"ke":                                {-0.02, 37.91},
	"kenya":                             {-0.02, 37.91},
	"kg":                                {41.2, 74.77},
	"kh":                                {12.57, 104.99},
	"ki":                                {-3.37, -168.73},
	"kiribati":                          {-3.37, -168.73},
	"km":                                {-11.88, 43.87},
	"kn":                                {17.36, -62.78},
	"korea, republic of":                {35.91, 127.77},
	"kosovo":                            {42.6, 20.9},
	"kp":                                {40.34, 127.51},
	"kr":                                {35.91, 127.77},
	"kuwait":                            {29.31, 47.48},
	"kw":                                {29.31, 47.48},
	"ky":                                {19.51, -80.57},
	"kyrgyzstan":                        {41.2, 74.77},
	"kz":                                {48.02, 66.92},
	"la":                                {19.86, 102.5},
	"laos":                              {19.86, 102.5},
	"latvia":                            {56.88, 24.6},
	"lb":                                {33.85, 35.86},
	"lc":                                {13.91, -60.98},
	"lebanon":                           {33.85, 35.86},
	"lesotho":                           {-29.61, 28.23},
	"li":                                {47.17, 9.56},
	"liberia":                           {6.43, -9.43},
	"libya":                             {26.34, 17.23},
	"liechtenstein":                     {47.17, 9.56},
	"lithuania":                         {55.17, 23.88},
	"lk":                                {7.87, 80.77},
	"lr":                                {6.43, -9.43},
	"ls":                                {-29.61, 28.23},
	"lt":                                {55.17, 23.88},
	"lu":                                {49.82, 6.13},
	"luxembourg":                        {49.82, 6.13},
	"lv":                                {56.88, 24.6},
	"ly":                                {26.34, 17.23},
	"ma":                                {31.79, -7.09},
	"macao":                             {22.2, 113.54},
	"macau":                             {22.2, 113.54},
	"macedonia [fyrom]":                 {41.61, 21.75},
	"madagascar":                        {-18.77, 46.87},
	"malawi":                            {-13.25, 34.3},
	"malaysia":                          {4.21, 101.98},
	"maldives":                          {3.2, 73.22},
	"mali":                              {17.57, -4.0},
	"malta":                             {35.94, 14.38},
	"marshall islands":                  {7.13, 171.18},
	"martinique":                        {14.64, -61.02},
	"mauritania":                        {21.01, -10.94},
	"mauritius":                         {-20.35, 57.55},
	"mayotte":                           {-12.83, 45.17},
	"mc":                                {43.75, 7.41},
	"md":                                {47.41, 28.37},
	"me":                                {42.71, 19.37},
	"mexico":                            {23.63, -102.55},
	"mg":                                {-18.77, 46.87},
	"mh":                                {7.13, 171.18},
	"micronesia":                        {7.43, 150.55},
	"mk":                                {41.61, 21.75},
	"ml":                                {17.57, -4.0},
	"mm":                                {21.91, 95.96},
	"mn":                                {46.86, 103.85},
	"mo":                                {22.2, 113.54},
	"moldova":                           {47.41, 28.37},
	"monaco":                            {43.75, 7.41},
	"mongolia":                          {46.86, 103.85},
	"montenegro":                        {42.71, 19.37},
	"montserrat":                        {16.74, -62.19},
	"morocco":                           {31.79, -7.09},
	"mozambique":                        {-18.67, 35.53},
	"mp":                                {17.33, 145.38},
	"mq":                                {14.64, -61.02},
	"mr":                                {21.01, -10.94},
	"ms":                                {16.74, -62.19},
	"mt":                                {35.94, 14.38},
	"mu":                                {-20.35, 57.55},
	"mv":                                {3.2, 73.22},
	"mw":                                {-13.25, 34.3},
	"mx":                                {23.63, -102.55},
	"my":                                {4.21, 101.98},
	"myanmar [burma]":                   {21.91, 95.96},
	"mz":                                {-18.67, 35.53},
	"na":                                {-22.96, 18.49},
	"namibia":                           {-22.96, 18.49},
	"nauru":                             {-0.52, 166.93},
	"nc":                                {-20.9, 165.62},
	"ne":                                {17.61, 8.08},
	"nepal":                             {28.39, 84.12},
	"netherlands":                       {52.13, 5.29},
	"netherlands antilles":              {12.23, -69.06},
	"new caledonia":                     {-20.9, 165.62},
	"new zealand":                       {-40.9, 174.89},
	"nf":                                {-29.04, 167.95},
	"ng":                                {9.08, 8.68},
	"ni":                                {12.87, -85.21},
	"nicaragua":                         {12.87, -85.21},
	"niger":                             {17.61, 8.08},
	"nigeria":                           {9.08, 8.68},
	"niue":                              {-19.05, -169.87},
	"nl":                                {52.13, 5.29},
	"no":                                {60.47, 8.47},
	"norfolk island":                    {-29.04, 167.95},
	"north korea":                       {40.34, 127.51},
	"northern mariana islands":          {17.33, 145.38},
	"norway":                            {60.47, 8.47},
	"np":                                {28.39, 84.12},
	"nr":                                {-0.52, 166.93},
	"nu":                                {-19.05, -169.87},
	"nz":                                {-40.9, 174.89},
	"om":                                {21.51, 55.92},
	"oman":                              {21.51, 55.92},
	"pa":                                {8.54, -80.78},
	"pakistan":                          {30.38, 69.35},
	"palau":                             {7.51, 134.58},
	"palestinian territories":           {31.95, 35.23},
	"panama":                            {8.54, -80.78},
	"papua new guinea":                  {-6.31, 143.96},
	"paraguay":                          {-23.44, -58.44},
	"pe":                                {-9.19, -75.02},
	"peru":                              {-9.19, -75.02},
	"pf":                                {-17.68, -149.41},
	"pg":                                {-6.31, 143.96},
	"ph":                                {12.88, 121.77},
	"philippines":                       {12.88, 121.77},
	"pitcairn islands":                  {-24.7, -127.44},
	"pk":                                {30.38, 69.35},
	"pl":                                {51.92, 19.15},
	"pm":                                {46.94, -56.27},
	"pn":                                {-24.7, -127.44},
	"poland":                            {51.92, 19.15},
	"portugal":                          {39.4, -8.22},
	"pr":                                {18.22, -66.59},
	"ps":                                {31.95, 35.23},
	"pt":                                {39.4, -8.22},
	"puerto rico":                       {18.22, -66.59},
	"pw":                                {7.51, 134.58},
	"py":                                {-23.44, -58.44},
	"qa":                                {25.35, 51.18},
	"qatar":                             {25.35, 51.18},
	"re":                                {-21.12, 55.54},
	"republic of the congo":             {-0.23, 15.83},
	"ro":                                {45.94, 24.97},
	"romania":                           {45.94, 24.97},
	"rs":                                {44.02, 21.01},
	"ru":                                {61.52, 105.32},
	"russia":                            {61.52, 105.32},
	"rw":                                {-1.94, 29.87},
	"rwanda":                            {-1.94, 29.87},
	"réunion":                           {-21.12, 55.54},
	"sa":                                {23.89, 45.08},
	"saint helena":                      {-24.14, -10.03},
	"saint kitts and nevis":             {17.36, -62.78},
	"saint lucia":                       {13.91, -60.98},
	"saint pierre and miquelon":         {46.94, -56.27},
	"saint vincent and the grenadines":  {12.98, -61.29},
	"samoa":                             {-13.76, -172.1},
	"san marino":                        {43.94, 12.46},
	"saudi arabia":                      {23.89, 45.08},
	"sb":                                {-9.65, 160.16},
	"sc":                                {-4.68, 55.49},
	"sd":                                {12.86, 30.22},
	"se":                                {60.13, 18.64},
	"senegal":                           {14.5, -14.45},
	"serbia":                            {44.02, 21.01},
	"seychelles":                        {-4.68, 55.49},
	"sg":                                {1.35, 103.82},
	"sh":                                {-24.14, -10.03},
	"si":                                {46.15, 15.0},
	"sierra leone":                      {8.46, -11.78},
	"singapore":                         {1.35, 103.82},
	"sj":                                {77.55, 23.67},
	"sk":                                {48.67, 19.7},
	"sl":                                {8.46, -11.78},
	"slovakia":                          {48.67, 19.7},
	"slovenia":                          {46.15, 15.0},
	"sm":                                {43.94, 12.46},
	"sn":                                {14.5, -14.45},
	"so":                                {5.15, 46.2},
	"solomon islands":                   {-9.65, 160.16},
	"somalia":                           {5.15, 46.2},
	"south africa":                      {-30.56, 22.94},
	"south georgia and the south sandwich islands": {-54.43, -36.59},
	"south korea":              {35.91, 127.77},
	"spain":                    {40.46, -3.75},
	"sr":                       {3.92, -56.03},
	"sri lanka":                {7.87, 80.77},
	"st":                       {0.19, 6.61},
	"sudan":                    {12.86, 30.22},
	"suriname":                 {3.92, -56.03},
	"sv":                       {13.79, -88.9},
	"svalbard and jan mayen":   {77.55, 23.67},
	"swaziland":                {-26.52, 31.47},
	"sweden":                   {60.13, 18.64},
	"switzerland":              {46.82, 8.23},
	"sy":                       {34.8, 39.0},
	"syria":                    {34.8, 39.0},
	"sz":                       {-26.52, 31.47},
	"são tomé and príncipe":    {0.19, 6.61},
	"taiwan":                   {23.7, 120.96},
	"tajikistan":               {38.86, 71.28},
	"tanzania":                 {-6.37, 34.89},
	"tc":                       {21.69, -71.8},
	"td":                       {15.45, 18.73},
	"tf":                       {-49.28, 69.35},
	"tg":                       {8.62, 0.82},
	"th":                       {15.87, 100.99},
	"thailand":                 {15.87, 100.99},
	"the netherlands":          {52.13, 5.29},
	"timor-leste":              {-8.87, 125.73},
	"tj":                       {38.86, 71.28},
	"tk":                       {-8.97, -171.86},
	"tl":                       {-8.87, 125.73},
	"tm":                       {38.97, 59.56},
	"tn":                       {33.89, 9.54},
	"to":                       {-21.18, -175.2},
	"togo":                     {8.62, 0.82},
	"tokelau":                  {-8.97, -171.86},
	"tonga":                    {-21.18, -175.2},
	"tr":                       {38.96, 35.24},
	"trinidad and tobago":      {10.69, -61.22},
	"tt":                       {10.69, -61.22},
	"tunisia":                  {33.89, 9.54},
	"turkey":                   {38.96, 35.24},
	"turkiye":                  {38.96, 35.24},
	"turkmenistan":             {38.97, 59.56},
	"turks and caicos islands": {21.69, -71.8},
	"tuvalu":                   {-7.11, 177.65},
	"tv":                       {-7.11, 177.65},
	"tw":                       {23.7, 120.96},
	"tz":                       {-6.37, 34.89},
	"türkiye":                  {38.96, 35.24},
	"u.s.":                     {37.09, -95.71},
	"u.s. virgin islands":      {18.34, -64.9},
	"u.s.a.":                   {37.09, -95.71},
	"ua":                       {48.38, 31.17},
	"ug":                       {1.37, 32.29},
	"uganda":                   {1.37, 32.29},
	"uk":                       {55.38, -3.44},
	"ukraine":                  {48.38, 31.17},
	"united arab emirates":     {23.42, 53.85},
	"united kingdom":           {55.38, -3.44},
	"united kingdom of great britain and northern ireland": {55.38, -3.44},
	"united states":            {37.09, -95.71},
	"united states of america": {37.09, -95.71},
	"uruguay":                  {-32.52, -55.77},
	"us":                       {37.09, -95.71},
	"usa":                      {37.09, -95.71},
	"uy":                       {-32.52, -55.77},
	"uz":                       {41.38, 64.59},
	"uzbekistan":               {41.38, 64.59},
	"va":                       {41.9, 12.45},
	"vanuatu":                  {-15.38, 166.96},
	"vatican city":             {41.9, 12.45},
	"vc":                       {12.98, -61.29},
	"ve":                       {6.42, -66.59},
	"venezuela":                {6.42, -66.59},
	"vg":                       {18.42, -64.64},
	"vi":                       {18.34, -64.9},
	"viet nam":                 {14.06, 108.28},
	"vietnam":                  {14.06, 108.28},
	"vn":                       {14.06, 108.28},
	"vu":                       {-15.38, 166.96},
	"wallis and futuna":        {-13.77, -177.16},
	"western sahara":           {24.22, -12.89},
	"wf":                       {-13.77, -177.16},
	"ws":                       {-13.76, -172.1},
	"xk":                       {42.6, 20.9},
	"ye":                       {15.55, 48.52},
	"yemen":                    {15.55, 48.52},
	"yt":                       {-12.83, 45.17},
	"za":                       {-30.56, 22.94},
	"zambia":                   {-13.13, 27.85},
	"zimbabwe":                 {-19.02, 29.15},
	"zm":                       {-13.13, 27.85},
	"zw":                       {-19.02, 29.15},
}

// CountryCentroid returns the centroid for a country name or ISO alpha-2 code
// (case-insensitive) and whether it was found. Zero egress.
func CountryCentroid(country string) (LatLon, bool) {
	k := strings.ToLower(strings.TrimSpace(country))
	if k == "" {
		return LatLon{}, false
	}
	if c, ok := countryCentroids[k]; ok {
		return c, true
	}
	// Some sources suffix a region ("Korea, Republic of"); try the head token.
	if i := strings.IndexAny(k, ",("); i > 0 {
		if c, ok := countryCentroids[strings.TrimSpace(k[:i])]; ok {
			return c, true
		}
	}
	return LatLon{}, false
}

// GeoPoint is one precise per-IP geolocation from GeoLocateBatch.
type GeoPoint struct {
	IP      string  `json:"ip"`
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
	City    string  `json:"city,omitempty"`
	Country string  `json:"country,omitempty"`
	Org     string  `json:"org,omitempty"` // ip-api "org"/"isp" — helps cloud heuristics
	AS      string  `json:"as,omitempty"`  // ip-api "as" string ("AS15169 Google LLC")
	OK      bool    `json:"ok"`            // false ⇒ ip-api returned "fail" for this IP
}

// ipapiBatchMax is ip-api.com's documented per-request cap.
const ipapiBatchMax = 100

// GeoLocateBatch resolves IPs to precise coordinates via ip-api.com's keyless
// batch endpoint. It chunks to the 100-IP cap and returns one GeoPoint per IP
// that resolved. This EGRESSES directly from the calling host — opt-in only.
//
// The endpoint is plain HTTP (the free tier has no HTTPS); we send only IPs and
// request the minimal field mask. No key, no auth, nothing sensitive on the wire.
func GeoLocateBatch(ctx context.Context, c *http.Client, ips []string) ([]GeoPoint, error) {
	if c == nil {
		c = &http.Client{Timeout: 15 * time.Second}
	}
	var out []GeoPoint
	for start := 0; start < len(ips); start += ipapiBatchMax {
		end := start + ipapiBatchMax
		if end > len(ips) {
			end = len(ips)
		}
		chunk := ips[start:end]
		type q struct {
			Query  string `json:"query"`
			Fields string `json:"fields"`
		}
		reqBody := make([]q, len(chunk))
		for i, ip := range chunk {
			reqBody[i] = q{Query: ip, Fields: "status,country,city,lat,lon,org,isp,as,query"}
		}
		buf, err := json.Marshal(reqBody)
		if err != nil {
			return out, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://ip-api.com/batch", strings.NewReader(string(buf)))
		if err != nil {
			return out, err
		}
		req.Header.Set("User-Agent", httpUA)
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			return out, err
		}
		var arr []struct {
			Status  string  `json:"status"`
			Country string  `json:"country"`
			City    string  `json:"city"`
			Lat     float64 `json:"lat"`
			Lon     float64 `json:"lon"`
			Org     string  `json:"org"`
			ISP     string  `json:"isp"`
			AS      string  `json:"as"`
			Query   string  `json:"query"`
		}
		err = json.NewDecoder(resp.Body).Decode(&arr)
		resp.Body.Close()
		if err != nil {
			return out, err
		}
		for _, a := range arr {
			org := a.Org
			if org == "" {
				org = a.ISP
			}
			out = append(out, GeoPoint{
				IP: a.Query, Lat: a.Lat, Lon: a.Lon, City: a.City,
				Country: a.Country, Org: org, AS: a.AS, OK: a.Status == "success",
			})
		}
	}
	return out, nil
}
